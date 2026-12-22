#!/usr/bin/env python3
"""Check the Rust version that this repository pins in `rust-toolchain.toml`.

Security in one line: read-only checks of a supply-chain pin (NIST SP 800-218 PO.3, NIST SP 800-53 CM-2 and
SI-2); strict allow-list parsing of every input (CWE-20); the controls are listed under "Security controls".

Purpose:
    `rust-toolchain.toml` in the repository root is the ONE place that names the Rust compiler for every
    build of this repository: rustup reads it for each `cargo` / `rustc` call inside the checkout, on a
    developer's machine and on the CI runners alike. Until 2026-12-22 the file said `stable`, which moves
    by itself every six weeks; a new clippy lint in Rust 1.100 then turned `main` red with no code change
    (docs/CHANGELOG.md, 2026-12-22). The file now names one exact release, and this script keeps the three
    promises that go with a pin:
      pinned     print the pinned version (for scripts and workflow steps, so no second copy is needed),
      check      the pin is an exact release, has the components CI needs, is not below the workspace's
                 minimum Rust (`rust-version` in Cargo.toml), the container files build with the image of
                 the same release, and the compiler that `rustc` starts in this checkout really is the
                 pinned one,
      freshness  compare the pin with the newest stable release and fail when the pin has been behind it
                 for longer than the allowed number of days, or is two or more feature releases behind,
                 so an old compiler cannot sit unnoticed; fail as well when a container file does not
                 follow the pin, because rustup does not read the pin for the image a build starts from.
Inputs:
    `rust-toolchain.toml`, `Cargo.toml` and the container files (CONTAINER_FILES below) of the repository
    (trusted project files, still parsed strictly), the first line of `rustc --version`, and for
    `freshness` the official stable channel manifest from static.rust-lang.org (UNTRUSTED network data) or
    a local copy of it.
Outputs:
    Plain text on stdout, one line per fact or check. Exit code 0 = all good, 1 = a check failed or the
    pin is stale, 2 = wrong usage or an unreadable / malformed pin file, 3 = could not find out (no
    `rustc`, network or manifest problem). "Could not find out" is never reported as "good".
Trust boundaries:
    The manifest crosses the network: it is fetched over HTTPS with certificate and host name checks from
    one fixed host, redirects are refused, the download is size-capped and time-limited, and only two
    fields are read from it, each through an allow-list pattern. Nothing from the manifest is executed,
    written to disk or passed to a shell.
Security controls:
    - Fixed HTTPS URL, no redirects, no caller-supplied URL: no server-side request forgery or downgrade
      (CWE-918, CWE-601, CWE-319; NIST SP 800-53 SC-8, SC-23).
    - Allow-list parsing of every value (CWE-20); size cap and timeout on the download (CWE-400, CWE-770).
    - `rustc` is started without a shell and with a fixed argument list (CWE-78). A `path` key (a local
      compiler folder) and a legacy `rust-toolchain` file are refused before that, so the file that was
      checked is the one rustup uses and it cannot name a program to run (CWE-426, CWE-829).
    - Every error is printed as one line with control characters replaced (CWE-150, CWE-117).
    - The pin itself is a supply-chain control: every build uses one reviewed compiler release
      (NIST SP 800-218 PO.3 and PW.6, NIST SP 800-53 CM-2 and SA-10); `freshness` keeps the update path
      open so that fixes in newer releases are taken up (NIST SP 800-53 SI-2, CWE-1104).
    - A container file may start only from the official Rust image of the pinned release, named with its
      SHA-256 digest, so a moved tag cannot bring another compiler (CWE-829, NIST SP 800-161 SR-3). A file
      that is missing, or a FROM line that cannot be judged, is a failure and never a pass.
Usage:
    python3 -I scripts/rust_toolchain.py pinned
    python3 -I scripts/rust_toolchain.py check [--no-rustc]
    python3 -I scripts/rust_toolchain.py freshness [--max-age-days 14]
    Full description: docs/commands/rust-toolchain.md. The pin file: docs/configuration/rust-toolchain.md.
Dependencies:
    Python 3.11 or newer, standard library only (`tomllib` reads TOML; `urllib` fetches the manifest).
    No third-party package, so there is nothing to install and nothing to audit beyond Python itself.
"""
import argparse
import datetime
import os
import pathlib
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request

# The repository root: this file lives in <root>/scripts/.
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
# Name of the pin file that rustup reads (https://rust-lang.github.io/rustup/overrides.html).
PIN_FILE = "rust-toolchain.toml"
# The older name of the same file. When both exist in one folder, rustup uses THIS one "for backwards
# compatibility" (same page), so its presence would silently replace the pin.
LEGACY_PIN_FILE = "rust-toolchain"
# An exact stable release: three plain numbers. `stable`, `1.100`, `nightly-2026-01-01` and `1.100.1-beta`
# all move or are not releases, so they are not pins.
# SECURITY: allow-list pattern; the value is later compared, printed and may be handed to rustup by callers (CWE-20).
EXACT_VERSION_RE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}")
# `rust-version` in Cargo.toml: two or three numbers (Cargo allows both).
MSRV_RE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}(\.[0-9]{1,4})?")
# First line of `rustc --version`: "rustc 1.100.1 (20ddd0171 2026-11-25)". A beta or nightly compiler prints
# "rustc 1.101.0-beta.3 (...)"; the suffix is kept, so such a compiler never equals an exact pin.
RUSTC_VERSION_RE = re.compile(r"rustc ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[0-9A-Za-z.]{1,32})?)(?: .*)?")
# `[pkg.rust] version` in the channel manifest: "1.100.1 (20ddd0171 2026-11-25)".
MANIFEST_VERSION_RE = re.compile(r"([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}) \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\)")
# Dates in the manifest and on the command line.
ISO_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# Components the CI steps `cargo fmt` and `cargo clippy` need from the pinned toolchain.
REQUIRED_COMPONENTS = ("rustfmt", "clippy")
# The container files that build Rust code of this repository, as paths from the repository root. It is a fixed list
# and not a search, so that a file that was not downloaded or was renamed is an error instead of "nothing to check".
# The weekly workflow (.github/workflows/rust-pin-age.yml) downloads exactly these files: add a new one here AND
# there. Tests fail when a container file with a Rust image is missing here, or when the workflow lacks one.
CONTAINER_FILES = ("Dockerfile", "deploy/nexus-stuns/Containerfile")
# `FROM [--platform=...] IMAGE [AS NAME]`, the line that chooses the image a build stage starts from
# (https://docs.docker.com/reference/dockerfile/#from). Matched against one whole, already joined line.
FROM_RE = re.compile(r"FROM(?:\s+--[a-z]+=\S+)*\s+(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
# The one form of a Rust image that is allowed: the official image on Docker Hub, one exact release with or without a
# Linux variant such as `-bookworm`, and the digest of the image.
# SECURITY: with a digest the registry can only deliver exactly that image, whatever happens to the tag (CWE-829).
RUST_IMAGE_RE = re.compile(
    r"(?:docker\.io/library/)?rust:([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:-[a-z0-9.-]{1,40})?@sha256:[0-9a-f]{64}"
)
# The official manifest of the stable channel; rustup itself reads this file to find the newest release.
# SECURITY: one fixed HTTPS URL. No option changes the host or scheme (CWE-918, CWE-319).
STABLE_MANIFEST_URL = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
# The manifest is under 1 MiB (894 KiB on 2026-12-22); the cap leaves room to grow and stops an endless body.
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
# Seconds to wait for the manifest.
NETWORK_TIMEOUT_S = 30
# `rustc --version` can take minutes the first time, because rustup then downloads the pinned toolchain.
RUSTC_TIMEOUT_S = 900
# Rust publishes a new stable release every six weeks. Raising the pin within two weeks of a release keeps
# the compiler current without racing the release day. See docs/configuration/rust-toolchain.md.
DEFAULT_MAX_AGE_DAYS = 14
# A pin this many feature releases (1.N.0) behind the newest stable is stale whatever the dates say: it has
# then been behind for at least one full six-week cycle. No option changes this number.
# SECURITY: the manifest only tells the date of the NEWEST release, so each new release would restart the day
# count; this second rule is what stops a pin from staying "a little behind" for ever (NIST SP 800-53 SI-2).
MAX_FEATURE_RELEASES_BEHIND = 2

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_UNKNOWN = 3


class PinError(Exception):
    """The pin file or Cargo.toml is missing, unreadable or malformed (exit code 2)."""


class UnknownError(Exception):
    """A fact could not be established: no `rustc`, no network, a manifest that does not parse (exit code 3)."""


def parse_version(text: str) -> tuple[int, ...]:
    """Turn `"1.100.1"` or `"1.95"` into a tuple of integers for comparison.

    Args:
        text: digits and dots only; callers match it against EXACT_VERSION_RE or MSRV_RE first.
    Returns:
        The numbers, e.g. `(1, 100, 1)`.
    Security: only called on values that already passed an allow-list pattern, so `int()` sees short digit
        runs and cannot be fed huge or non-numeric input (CWE-20).
    """
    return tuple(int(part) for part in text.split("."))


def read_toml(path: pathlib.Path) -> dict:
    """Read one TOML file of the repository.

    Args:
        path: file to read.
    Returns:
        The parsed table.
    Raises:
        PinError: the file is missing, is not a regular file, is larger than 1 MiB or is not valid TOML.
    Security: `tomllib` only parses data and cannot run code (unlike `eval` or YAML `load`); the size cap
        bounds memory for a file that someone replaced with something huge (CWE-400).
    """
    if not path.is_file():
        raise PinError(f"{path.name} is missing in {path.parent}")
    # SECURITY: both files are a few KiB; a larger one is not what this script expects (CWE-400).
    if path.stat().st_size > 1024 * 1024:
        raise PinError(f"{path.name} is larger than 1 MiB")
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise PinError(f"{path.name} cannot be read as TOML: {error}") from error


def read_pin(repo: pathlib.Path) -> tuple[str, list[str]]:
    """Read the pinned version and the component list from `rust-toolchain.toml`.

    Args:
        repo: repository root.
    Returns:
        `(version, components)`, e.g. `("1.100.1", ["rustfmt", "clippy"])`.
    Raises:
        PinError: no `[toolchain] channel`, the channel is not one exact release such as `1.100.1`, the
            table has a `path` key, or a file with the older name `rust-toolchain` lies next to the pin file.
    Security: the version must match EXACT_VERSION_RE in full, so a moving channel name (`stable`,
        `nightly`) or stray text can never pass as a pin or reach a later command line (CWE-20). A second
        file that rustup would prefer is refused, so the checked file is the one that is really used.
    """
    # SECURITY: rustup prefers the legacy file over the .toml one. `lexists` also sees a dangling link.
    if os.path.lexists(repo / LEGACY_PIN_FILE):
        raise PinError(
            f"a file named {LEGACY_PIN_FILE} lies next to {PIN_FILE}; rustup would use it instead of the pin. "
            "Delete it."
        )
    data = read_toml(repo / PIN_FILE)
    toolchain = data.get("toolchain")
    if not isinstance(toolchain, dict):
        raise PinError(f"{PIN_FILE} has no [toolchain] table")
    # SECURITY: `path` names a local folder whose compiler rustup would run in place of a release. It is
    # refused here, before `check` starts `rustc` in this folder, so a toolchain file can never make this
    # script run a program of its own choosing (CWE-426, CWE-829).
    if "path" in toolchain:
        raise PinError(f"{PIN_FILE}: the key path is not allowed; name a release with channel")
    channel = toolchain.get("channel")
    # SECURITY: full match against the allow-list pattern (CWE-20). The refused value is shown through
    # repr(), which escapes control characters, and is cut to 80 characters.
    if not isinstance(channel, str) or EXACT_VERSION_RE.fullmatch(channel) is None:
        raise PinError(
            f'{PIN_FILE}: channel must be one exact release such as "1.100.1", not {channel!r:.80}. '
            "A channel name like stable moves by itself and is not a pin."
        )
    components = toolchain.get("components", [])
    if not isinstance(components, list) or not all(isinstance(item, str) for item in components):
        raise PinError(f"{PIN_FILE}: components must be a list of names")
    return channel, components


def read_msrv(repo: pathlib.Path) -> str:
    """Read the workspace's minimum supported Rust version (`rust-version`) from the root `Cargo.toml`.

    Args:
        repo: repository root.
    Returns:
        The value as written, e.g. `"1.95"`.
    Raises:
        PinError: the key is missing or is not a version number.
    Security: allow-list match before the value is compared or printed (CWE-20).
    """
    data = read_toml(repo / "Cargo.toml")
    value = data.get("workspace", {}).get("package", {}).get("rust-version")
    if not isinstance(value, str) or MSRV_RE.fullmatch(value) is None:
        raise PinError("Cargo.toml: [workspace.package] rust-version is missing or not a version number")
    return value


def msrv_fits(msrv: str, pinned: str) -> bool:
    """True when the minimum Rust version is not newer than the pinned one.

    Args:
        msrv: `rust-version` from Cargo.toml (`"1.95"` or `"1.95.0"`).
        pinned: the pinned release (`"1.100.1"`).
    Returns:
        False when the pin could not build the workspace because Cargo would refuse the older compiler.
    Security: none beyond its callers' checks; pure comparison.
    """
    # A two-part minimum such as 1.95 means 1.95.0.
    low = parse_version(msrv) + (0,) * (3 - len(parse_version(msrv)))
    return low <= parse_version(pinned)


def parse_rustc_version(first_line: str) -> str:
    """Extract the release number from the first line of `rustc --version`.

    Args:
        first_line: e.g. `"rustc 1.100.1 (20ddd0171 2026-11-25)"`.
    Returns:
        `"1.100.1"`; for a pre-release compiler the number with its suffix, e.g. `"1.101.0-beta.3"`.
    Raises:
        UnknownError: the line does not look like rustc's version line.
    Security: allow-list pattern on text produced by another program (CWE-20); the text is never run.
    """
    match = RUSTC_VERSION_RE.fullmatch(first_line.strip())
    if match is None:
        raise UnknownError("rustc --version printed a line this script does not understand")
    return match.group(1)


def printable(text: str, limit: int = 600) -> str:
    """Make text from a file, the network or another program safe to print on one line.

    Args:
        text: any text.
        limit: longest result in characters.
    Returns:
        The text with every non-printable character (control codes, line breaks) replaced by `?`, cut to
        `limit` characters.
    Security: such text ends up on a terminal or in a CI log. Without this it could carry terminal control
        sequences or forge extra log lines (CWE-150, CWE-117); the cap bounds the output (CWE-400).
    """
    return "".join(char if char.isprintable() else "?" for char in text)[:limit]


def message_tail(text: str, lines: int = 2, limit: int = 300) -> str:
    """Shorten another program's error output to its last lines, made safe to print.

    Args:
        text: the program's standard error.
        lines: how many of the last non-empty lines to keep (rustup prints `error: ...` then `help: ...`).
        limit: longest result in characters.
    Returns:
        The lines joined with " / ", or `"no message"` when there are none.
    Security: see `printable`; the text comes from another program (CWE-150).
    """
    kept = [line.strip() for line in text.splitlines() if line.strip()][-lines:]
    return printable(" / ".join(kept) if kept else "no message", limit)


def active_rustc_version(repo: pathlib.Path) -> str:
    """Ask the `rustc` that starts inside the checkout for its version.

    With rustup installed this is the compiler `cargo` uses here: rustup picks it from `rust-toolchain.toml`
    (and downloads it first if it is missing), unless `RUSTUP_TOOLCHAIN` or `cargo +name` overrides the file.

    Args:
        repo: repository root; `rustc` is started with this folder as its working directory.
    Returns:
        The release number, e.g. `"1.100.1"`.
    Raises:
        UnknownError: `rustc` is not installed, did not answer in time or failed.
    Security: fixed argument list and no shell, so nothing from the environment or the repository is
        interpreted as a command (CWE-78). The environment is passed on unchanged on purpose: an override
        such as RUSTUP_TOOLCHAIN must show up here as a mismatch instead of being hidden.
    """
    try:
        # SECURITY: list form, shell=False (the default): no shell parses anything (CWE-78).
        result = subprocess.run(
            ["rustc", "--version"], cwd=repo, capture_output=True, text=True, timeout=RUSTC_TIMEOUT_S, check=False
        )
    except FileNotFoundError as error:
        raise UnknownError("rustc is not installed or not on PATH (install rustup from https://rustup.rs)") from error
    except subprocess.TimeoutExpired as error:
        raise UnknownError(f"rustc --version did not answer within {RUSTC_TIMEOUT_S} s") from error
    if result.returncode != 0:
        # rustup's own message says what is wrong (for example that the pinned toolchain is not installed
        # and automatic installation is switched off), so its last lines are passed on.
        raise UnknownError(f"rustc --version failed: {message_tail(result.stderr)}")
    return parse_rustc_version((result.stdout.splitlines() or [""])[0])


def container_lines(text: str) -> list[tuple[int, str]]:
    """Split a container file into instructions, the way the image build reads it.

    Args:
        text: content of a Dockerfile or Containerfile.
    Returns:
        `(line number, instruction)` for each instruction. A line that ends with a backslash is joined with the
        next one; comment lines and blank lines are dropped, also inside a joined instruction.
    Security: without the joining, `FROM \\` followed by the image on the next line would hide the image from
        the check (CWE-20). Text inside a here-document is not told apart; it can only cause a refusal.
    """
    found: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not parts:
            start = number
        if line.endswith("\\"):
            parts.append(line[:-1].strip())
            continue
        parts.append(line)
        found.append((start, " ".join(parts)))
        parts = []
    # A file that ends inside a continued instruction: keep what is there, so that it is still looked at.
    if parts:
        found.append((start, " ".join(parts)))
    return found


def rust_images(text: str) -> list[tuple[int, str]]:
    """Find the images in a container file that bring a Rust compiler or could bring one.

    Args:
        text: content of a Dockerfile or Containerfile.
    Returns:
        `(line number, image)` for every FROM line whose image has `rust` in its name, and for every one that is
        written with a variable (`FROM ${BASE}`), because nobody can tell what such a line starts from. A FROM
        line that names an earlier stage of the same file is not an image and is left out.
    Raises:
        PinError: a FROM line that does not have the documented form.
    Security: a line that is not understood is refused instead of skipped (fail closed, CWE-20). The name test is
        wide on purpose: an image such as `example/rust-musl` is found too and then refused by `judge_rust_image`.
    """
    found = []
    stages: set[str] = set()
    for number, line in container_lines(text):
        if line.split(None, 1)[0].upper() != "FROM":
            continue
        match = FROM_RE.fullmatch(line)
        if match is None:
            raise PinError(f"line {number}: a FROM line this script does not understand: {line!r:.120}")
        image, stage = match.group(1), match.group(2)
        # Stage names are compared without regard to case, as the image build does.
        if image.lower() not in stages and ("rust" in image.lower() or "$" in image):
            found.append((number, image))
        if stage:
            stages.add(stage.lower())
    return found


def judge_rust_image(image: str, pinned: str) -> str | None:
    """Say what is wrong with a Rust image of a container file.

    Args:
        image: the image as written in the FROM line.
        pinned: the release pinned in `rust-toolchain.toml`, e.g. `"1.100.1"`.
    Returns:
        None when the image is the official one, of exactly the pinned release, with a digest; otherwise one
        sentence that says what to change.
    Security: allow-list; every form that is not known to be good gets a sentence (CWE-20, CWE-829). The tag is
        only a label once a digest is given, so this cannot see a digest that belongs to another release. The
        container files therefore compare the compiler in the image with the pin while they build.
    """
    if "$" in image:
        return "is written with a variable, so its release cannot be checked; write the image out"
    match = RUST_IMAGE_RE.fullmatch(image)
    if match is None:
        return f"is not the official image in the form rust:{pinned}-VARIANT@sha256:DIGEST"
    if match.group(1) != pinned:
        return f"brings Rust {match.group(1)}, but {PIN_FILE} pins {pinned}; change the tag and the digest"
    return None


def container_problems(repo: pathlib.Path, pinned: str) -> list[str]:
    """Check every container file of the list against the pinned release.

    Args:
        repo: repository root.
        pinned: the release pinned in `rust-toolchain.toml`.
    Returns:
        One line per problem, empty when every file builds with the pinned release.
    Raises:
        PinError: a file of the list is missing, is larger than 1 MiB, is not UTF-8 text, or has a FROM line that
            cannot be read.
    Security: fails closed. A missing file and a file without any Rust image are problems and not "nothing to
        check", so the list and the workflow's download list cannot silently run empty (NIST SP 800-53 CM-2).
    """
    problems = []
    for name in CONTAINER_FILES:
        path = repo / name
        if not path.is_file():
            raise PinError(f"{name} is missing in {repo}; it is on the list CONTAINER_FILES of this script")
        # SECURITY: these files are a few KiB; the cap bounds memory for one that was replaced (CWE-400).
        if path.stat().st_size > 1024 * 1024:
            raise PinError(f"{name} is larger than 1 MiB")
        try:
            images = rust_images(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as error:
            raise PinError(f"{name} cannot be read: {error}") from error
        except PinError as error:
            raise PinError(f"{name}, {error}") from error
        if not images:
            problems.append(f"{name}: no Rust image found; take the file off the list CONTAINER_FILES of this script")
        for number, image in images:
            problem = judge_rust_image(image, pinned)
            if problem is not None:
                # SECURITY: text from a file, printed as one safe line of limited length (CWE-150, CWE-117).
                problems.append(printable(f"{name}, line {number}: the image {image[:200]} {problem}"))
    return problems


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every HTTP redirect.

    Security: the manifest is served directly from the fixed host. Following a redirect could send the
    request to another host or to plain HTTP (CWE-601, CWE-918, CWE-319); a redirect is treated as an error.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - signature from the base class
        return None


def fetch_stable_manifest() -> str:
    """Download the stable channel manifest from static.rust-lang.org.

    Returns:
        The manifest as text.
    Raises:
        UnknownError: the host cannot be reached, answers with an error or a redirect, sends more than
            MAX_MANIFEST_BYTES or sends bytes that are not UTF-8.
    Security: HTTPS with the default certificate and host name verification (never switched off), a fixed
        URL, no redirects, a timeout and a size cap (CWE-295, CWE-918, CWE-400). A proxy from the
        environment (HTTPS_PROXY) is honoured, as for every other tool on the machine.
    """
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(STABLE_MANIFEST_URL, headers={"User-Agent": "rust-toolchain-check"})
    try:
        # SECURITY: default TLS context = certificate and host name are verified (CWE-295).
        with opener.open(request, timeout=NETWORK_TIMEOUT_S) as response:
            # SECURITY: read one byte more than the cap to notice an oversized body, then stop (CWE-400).
            body = response.read(MAX_MANIFEST_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise UnknownError(f"the stable channel manifest could not be fetched: {error}") from error
    if len(body) > MAX_MANIFEST_BYTES:
        raise UnknownError("the stable channel manifest is larger than expected")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise UnknownError("the stable channel manifest is not UTF-8 text") from error


def parse_stable_manifest(text: str) -> tuple[str, datetime.date]:
    """Read the newest stable release and its publication date from a channel manifest.

    Args:
        text: content of `channel-rust-stable.toml` (untrusted).
    Returns:
        `(version, date)`, e.g. `("1.100.1", date(2026, 11, 27))`.
    Raises:
        UnknownError: the text is not TOML or lacks the two fields in the expected form.
    Security: the manifest is untrusted input. Only `date` and `pkg.rust.version` are read, each through a
        full allow-list match; anything else in the file is ignored and nothing is executed (CWE-20).
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise UnknownError(f"the stable channel manifest is not valid TOML: {error}") from error
    date_text = data.get("date")
    pkg = data.get("pkg")
    rust = pkg.get("rust") if isinstance(pkg, dict) else None
    version_text = rust.get("version") if isinstance(rust, dict) else None
    # SECURITY: full matches against allow-list patterns before any use (CWE-20).
    if not isinstance(date_text, str) or ISO_DATE_RE.fullmatch(date_text) is None:
        raise UnknownError("the stable channel manifest has no usable date")
    match = MANIFEST_VERSION_RE.fullmatch(version_text) if isinstance(version_text, str) else None
    if match is None:
        raise UnknownError("the stable channel manifest has no usable Rust version")
    try:
        published = datetime.date.fromisoformat(date_text)
    except ValueError as error:
        raise UnknownError("the stable channel manifest has an impossible date") from error
    return match.group(1), published


def feature_releases_behind(pinned: str, newest: str) -> int:
    """Count how many feature releases (1.N.0) the newest stable release is ahead of the pin.

    Args:
        pinned: pinned release, e.g. `"1.100.1"`.
        newest: newest stable release, e.g. `"1.102.0"`.
    Returns:
        0 when both are the same feature release (only a point release differs, or the pin is not behind),
        otherwise the difference of the middle numbers, e.g. 2 for the example above. A newer first number
        (a future Rust 2) counts as MAX_FEATURE_RELEASES_BEHIND, which is always stale.
    Security: pure arithmetic on values that already passed an allow-list pattern (CWE-20).
    """
    pin, new = parse_version(pinned), parse_version(newest)
    if new[0] > pin[0]:
        return MAX_FEATURE_RELEASES_BEHIND
    if new[0] < pin[0]:
        return 0
    return max(0, new[1] - pin[1])


def judge_freshness(
    pinned: str, newest: str, published: datetime.date, today: datetime.date, max_age_days: int
) -> tuple[str, int]:
    """Decide whether the pin is current enough.

    Two rules make a pin stale. The age rule: a newer release exists and was published more than
    `max_age_days` ago. The distance rule: the newest release is MAX_FEATURE_RELEASES_BEHIND or more feature
    releases ahead. The second rule is needed because the manifest gives only the date of the newest
    release, so every new release restarts the day count of the first rule.

    Args:
        pinned: pinned release.
        newest: newest stable release from the manifest.
        published: day the newest stable release was published.
        today: the day to judge on.
        max_age_days: how many days the pin may stay behind a newer release.
    Returns:
        `(state, days)`: state is `"current"` (pin is the newest release), `"ahead"` (pin is newer than
        the manifest, e.g. a manifest copy that is out of date), `"behind"` (a newer release exists, is at
        most `max_age_days` old and is less than MAX_FEATURE_RELEASES_BEHIND feature releases ahead) or
        `"stale"` (one of the two rules above); days is the age of the newest release in days, never
        below 0.
    Security: pure comparison of already validated values. The result drives an exit code only. A pin can
        be reported as merely "behind" for one release cycle at most (NIST SP 800-53 SI-2).
    """
    # A manifest date after `today` (a clock that is behind, or an old `--today`) counts as published today.
    days = max(0, (today - published).days)
    if parse_version(pinned) == parse_version(newest):
        return "current", days
    if parse_version(pinned) > parse_version(newest):
        return "ahead", days
    # SECURITY: distance rule first, so a fresh release date can never hide an old pin (see the constant).
    if feature_releases_behind(pinned, newest) >= MAX_FEATURE_RELEASES_BEHIND:
        return "stale", days
    return ("behind", days) if days <= max_age_days else ("stale", days)


def repo_dir(text: str) -> pathlib.Path:
    """argparse type for `--repo`: an existing folder.

    Security: the path is only used to read two named files in that folder and as rustc's working
        directory; it is resolved first, so the messages show where the script really looked (CWE-22).
    """
    path = pathlib.Path(text).resolve()
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"not a folder: {text}")
    return path


def iso_date(text: str) -> datetime.date:
    """argparse type for `--today`: a calendar day as YYYY-MM-DD.

    Security: allow-list pattern, then a real calendar check (CWE-20).
    """
    if ISO_DATE_RE.fullmatch(text) is None:
        raise argparse.ArgumentTypeError("expected YYYY-MM-DD")
    try:
        return datetime.date.fromisoformat(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("not a real calendar day") from error


def day_count(text: str) -> int:
    """argparse type for `--max-age-days`: a whole number from 0 to 365.

    Security: range check, so the limit cannot be set so high that the check never fails (CWE-20).
    """
    if re.fullmatch(r"[0-9]{1,3}", text) is None or int(text) > 365:
        raise argparse.ArgumentTypeError("expected a whole number of days from 0 to 365")
    return int(text)


def manifest_file(text: str) -> pathlib.Path:
    """argparse type for `--manifest-file`: an existing regular file no larger than the download cap.

    Security: the file is read as data only; the same size cap as for the download applies (CWE-400).
    """
    path = pathlib.Path(text)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"not a file: {text}")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise argparse.ArgumentTypeError("the manifest file is larger than expected")
    return path


def cmd_pinned(args: argparse.Namespace) -> int:
    """`pinned`: print the pinned release and nothing else, for use in scripts.

    Security: the printed value passed EXACT_VERSION_RE, so a caller can put it on a command line.
    """
    version, _components = read_pin(args.repo)
    print(version)
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    """`check`: the pin is exact, complete, not below the minimum Rust, and used by the container files and here.

    Returns:
        EXIT_OK when every check passes, EXIT_FAILED when one fails. Raises UnknownError when `rustc`
        cannot be asked (unless `--no-rustc`).
    Security: fails closed. A compiler that differs from the pin, or one that cannot be asked, is never
        reported as fine (NIST SP 800-53 CM-2: the build must use the recorded baseline).
    """
    version, components = read_pin(args.repo)
    msrv = read_msrv(args.repo)
    failed = False
    print(f"ok    {PIN_FILE} pins Rust {version}")
    missing = [name for name in REQUIRED_COMPONENTS if name not in components]
    if missing:
        failed = True
        print(f"FAIL  {PIN_FILE}: components lack {', '.join(missing)} (the CI format and lint steps need them)")
    else:
        print(f"ok    components include {', '.join(REQUIRED_COMPONENTS)}")
    if msrv_fits(msrv, version):
        print(f"ok    minimum Rust in Cargo.toml ({msrv}) is not newer than the pin")
    else:
        failed = True
        print(f"FAIL  Cargo.toml asks for Rust {msrv} or newer, but the pin is {version}: raise the pin")
    # rustup does not choose the image of a container build, so the container files carry the release themselves.
    problems = container_problems(args.repo, version)
    if problems:
        failed = True
        for problem in problems:
            print(f"FAIL  {problem}")
    else:
        print(f"ok    the container files build with the Rust {version} image: {', '.join(CONTAINER_FILES)}")
    if args.no_rustc:
        print("note  the installed compiler was not checked (--no-rustc)")
    else:
        active = active_rustc_version(args.repo)
        if active == version:
            print(f"ok    rustc in this checkout is {active}")
        else:
            failed = True
            print(
                f"FAIL  rustc in this checkout is {active}, not the pinned {version}. Is RUSTUP_TOOLCHAIN set, "
                "is cargo started with +name, or is Rust installed without rustup?"
            )
    print("FAILED" if failed else "PASS")
    return EXIT_FAILED if failed else EXIT_OK


def cmd_freshness(args: argparse.Namespace) -> int:
    """`freshness`: compare the pin with the newest stable release, and the container files with the pin.

    Returns:
        EXIT_OK when the pin is the newest release or a newer one came out within the allowed number of
        days, and every container file builds with the pinned release. EXIT_FAILED when the pin has been
        behind for longer, is two or more feature releases behind, or a container file does not follow it.
        Raises UnknownError when the newest release cannot be established.
    Security: keeps the update path open (NIST SP 800-53 SI-2, CWE-1104). A network or parse problem
        gives exit code 3, never "current".
    """
    version, _components = read_pin(args.repo)
    if args.manifest_file is not None:
        try:
            text = args.manifest_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise UnknownError(f"the manifest file cannot be read: {error}") from error
        source = "a local manifest copy"
    else:
        text = fetch_stable_manifest()
        source = "static.rust-lang.org"
    newest, published = parse_stable_manifest(text)
    today = args.today or datetime.datetime.now(datetime.timezone.utc).date()
    state, days = judge_freshness(version, newest, published, today, args.max_age_days)
    print(f"pinned         Rust {version} ({PIN_FILE})")
    print(f"newest stable  Rust {newest}, published {published.isoformat()}, {days} day(s) ago ({source})")
    # Both questions are answered in every run, so one red run shows everything that has to change.
    problems = container_problems(args.repo, version)
    for problem in problems:
        print(f"STALE {problem}")
    if not problems:
        print(f"containers     {', '.join(CONTAINER_FILES)} build with the pinned release")
    how = (
        "How to raise it: docs/configuration/rust-toolchain.md. "
        "Raise it at once if the release fixes a security advisory."
    )
    if state == "stale":
        gap = feature_releases_behind(version, newest)
        if gap >= MAX_FEATURE_RELEASES_BEHIND:
            print(f"STALE the pin is {gap} feature releases behind the newest stable release. {how}")
        else:
            print(f"STALE the pin has been behind for more than {args.max_age_days} day(s). {how}")
    # SECURITY: PASS is printed only when both the pin and the container files are fine (fail closed).
    if problems or state == "stale":
        return EXIT_FAILED
    if state == "current":
        print("PASS  the pin is the newest stable release")
    elif state == "ahead":
        print("PASS  the pin is newer than this manifest (is the manifest copy out of date?)")
    else:
        left = args.max_age_days - days
        print(f"PASS  a newer release exists; raise the pin within {left} day(s). {how}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the command line: three sub-commands, each with `--repo`.

    Security: every option value goes through a type function with an allow-list or range check (CWE-20).
    """
    parser = argparse.ArgumentParser(
        prog="rust_toolchain.py",
        description="Check the Rust release pinned in rust-toolchain.toml (docs/commands/rust-toolchain.md).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_repo(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "--repo", type=repo_dir, default=REPO_ROOT, help="repository root (default: this script's repository)"
        )

    pinned = sub.add_parser("pinned", help="print the pinned Rust release")
    add_repo(pinned)
    pinned.set_defaults(run=cmd_pinned)

    check = sub.add_parser("check", help="check the pin and that rustc in this checkout is the pinned release")
    add_repo(check)
    check.add_argument(
        "--no-rustc", action="store_true", help="check the files only; do not start rustc (no Rust installed)"
    )
    check.set_defaults(run=cmd_check)

    fresh = sub.add_parser(
        "freshness", help="compare the pin with the newest stable Rust release, and the container files with the pin"
    )
    add_repo(fresh)
    fresh.add_argument(
        "--max-age-days",
        type=day_count,
        default=DEFAULT_MAX_AGE_DAYS,
        help=f"days the pin may stay behind a newer release, 0 to 365 (default {DEFAULT_MAX_AGE_DAYS})",
    )
    fresh.add_argument(
        "--manifest-file", type=manifest_file, default=None, help="read this copy of the manifest; no network"
    )
    fresh.add_argument(
        "--today", type=iso_date, default=None, help="judge as of this day, YYYY-MM-DD (default: today, UTC)"
    )
    fresh.set_defaults(run=cmd_freshness)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one sub-command and map errors to exit codes.

    Args:
        argv: arguments without the program name (default: the process arguments).
    Returns:
        0, 1, 2 or 3 as described in the module header.
    Security: errors print one plain line with control characters removed and no stack trace (fail
        closed, no internals in the output; CWE-209, CWE-150).
    """
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except PinError as error:
        # Results printed so far go out first, so a log shows the lines in the order they happened.
        sys.stdout.flush()
        # SECURITY: error text can quote a file, the network or another program; print it as one safe line.
        print(f"ERROR {printable(str(error))}", file=sys.stderr)
        return EXIT_USAGE
    except UnknownError as error:
        sys.stdout.flush()
        print(f"UNKNOWN {printable(str(error))}", file=sys.stderr)
        return EXIT_UNKNOWN


if __name__ == "__main__":
    sys.exit(main())
