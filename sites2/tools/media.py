#!/usr/bin/env python3
"""media.py -- make the web copies of the pictures, screenshots and sounds shown on sites2.

Purpose
    The sites2 prototype shows only things NEXUS really produced. This tool is what makes that
    checkable: every item on the site is listed in ``sites2/src/media.json`` with the repository
    file it came from (an archived HistoryTest artifact, a tracked desktop screenshot or the
    project logo). For each item the tool

      1. reads the source file and takes its SHA-256,
      2. when the item names a HistoryTest run, compares that digest with the one in the run's
         ``manifest.json`` and refuses to continue on a mismatch,
      3. writes the web copy into ``sites2/assets/media/`` (a WebP for generated pictures, a
         byte-identical copy for screenshots and sounds, a resized PNG for the logo), and
      4. records source path, source digest, output digest, size and dimensions in
         ``sites2/assets/media/manifest.json``, which the builder and ``check.mjs`` read.

Inputs (trusted repository paths only)
    sites2/src/media.json and the files it names. Nothing is read from the network.

Outputs (only inside sites2/assets/media/)
    one file per item, plus manifest.json.

Trust boundary
    All inputs are files tracked in this repository. They are still parsed defensively, because
    an archived artifact is bytes some program wrote.

Security controls
    - CWE-22 (path traversal): every source must resolve inside the repository root and every
      output inside sites2/assets/media/; names are checked against an allow-list pattern.
    - CWE-20 / CWE-434: Pillow is told to accept PNG and JPEG only (``formats=``), so no other
      decoder (TIFF, PSD, ...) can be reached; pictures over 4096 px a side or 16 megapixels are
      refused (CWE-400, decompression bombs); copied files are limited to 2 MiB.
    - CWE-345 / NIST SI-7, AU-10: the source digest is compared with the HistoryTest manifest,
      so a picture on the site is provably the archived evidence.
    - No shell, no eval, no network (CWE-78, CWE-94).

Dependencies
    Python 3.11+ standard library and Pillow (pinned in sites2/tools/requirements.txt). Pillow is
    the same imaging library branding/make_icons.py already uses. Only Image.open / convert /
    resize / save are used; ImageMath is never used (see docs/SECURITY-LOG.md, 2026-12-22).

Usage
    python3 -I sites2/tools/media.py            # write the web copies and the manifest
    python3 -I sites2/tools/media.py --check    # write nothing; exit 1 if anything is stale

Exit codes
    0 done / up to date; 1 a check failed (the message names the item); 2 bad arguments.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
from pathlib import Path

from PIL import Image

TOOLS = Path(__file__).resolve().parent
SITE = TOOLS.parent
REPO = SITE.parent
MEDIA_DIR = SITE / "assets" / "media"
SOURCE_LIST = SITE / "src" / "media.json"
MANIFEST = MEDIA_DIR / "manifest.json"

# SECURITY: allow-list for output file names; no path separators, no dot-files (CWE-22).
OUT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,60}\.(webp|png|wav)$")
ITEM_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,60}$")
RUN_ID = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}Z_[A-Za-z0-9._-]{1,80}$")
ALLOWED_OPS = {"webp", "copy", "logo"}
MAX_SIDE = 4096
MAX_PIXELS = 16_000_000
MAX_COPY_BYTES = 2 * 1024 * 1024
# WebP quality for generated pictures. 90 keeps the pictures visually the same as the PNG; the
# byte-exact originals stay in HistoryTest and every caption on the site links to them.
WEBP_QUALITY = 90


class MediaError(Exception):
    """A media item failed a check. The message names the item and the reason."""


def sha256_bytes(data: bytes) -> str:
    """Return the lower-case hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def inside(path: Path, root: Path) -> bool:
    """True when ``path`` (resolved, symlinks followed) is ``root`` or below it.

    Security: the containment test behind every read and write (CWE-22).
    """
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def read_source(item: dict) -> tuple[Path, bytes]:
    """Read an item's source file after checking that it stays inside the repository.

    Returns the repository-relative path and the bytes. Raises MediaError otherwise.
    """
    rel = item.get("source", "")
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
        raise MediaError(f"{item.get('id')}: source must be a repository-relative path")
    path = REPO / rel
    # SECURITY: resolve() follows symlinks, so a link pointing outside the repository is refused.
    if not inside(path, REPO) or not path.is_file():
        raise MediaError(f"{item['id']}: source {rel} is missing or outside the repository")
    return Path(rel), path.read_bytes()


def check_against_run(item: dict, rel: Path, digest: str) -> bool:
    """Compare the source digest with the HistoryTest manifest of the run the item names.

    Returns True when a run was named and its manifest lists this file with this digest,
    False when the item names no run (screenshots, the logo).
    Security: integrity link between the site and the archived evidence (NIST SI-7, AU-10).
    """
    run = item.get("run")
    if run is None:
        return False
    if not isinstance(run, str) or not RUN_ID.match(run):
        raise MediaError(f"{item['id']}: run id has an unexpected form")
    run_dir = REPO / "HistoryTest" / "runs" / run
    prefix = Path("HistoryTest") / "runs" / run
    try:
        inner = rel.relative_to(prefix).as_posix()
    except ValueError as exc:
        raise MediaError(f"{item['id']}: source is not inside run {run}") from exc
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        raise MediaError(f"{item['id']}: run {run} has no manifest.json")
    files = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", {})
    listed = files.get(inner, {}).get("sha256")
    if listed != digest:
        raise MediaError(f"{item['id']}: {inner} does not match the SHA-256 in the manifest of run {run}")
    return True


def open_picture(item: dict, data: bytes) -> Image.Image:
    """Decode a PNG or JPEG source with size limits and return it fully loaded.

    Security: ``formats`` is an allow-list, so Pillow cannot pick another decoder for crafted
    bytes (CWE-434); the pixel limits stop decompression bombs (CWE-400).
    """
    try:
        img = Image.open(io.BytesIO(data), formats=["PNG", "JPEG"])
    except Exception as exc:  # Pillow raises several types for bad input
        raise MediaError(f"{item['id']}: not a PNG or JPEG picture") from exc
    width, height = img.size
    if width > MAX_SIDE or height > MAX_SIDE or width * height > MAX_PIXELS:
        raise MediaError(f"{item['id']}: picture is larger than the allowed {MAX_SIDE} px / 16 MP")
    img.load()
    return img


def render(item: dict, data: bytes) -> tuple[bytes, int | None, int | None]:
    """Produce the web copy of one item. Returns (bytes, width, height); sizes are None for sounds."""
    op = item["op"]
    if op == "copy":
        if len(data) > MAX_COPY_BYTES:
            raise MediaError(f"{item['id']}: file is over the 2 MiB copy limit")
        if item["out"].endswith(".png"):
            img = open_picture(item, data)  # also validates that the bytes are a picture
            return data, img.size[0], img.size[1]
        # SECURITY: a sound is copied only if it starts like a RIFF/WAVE file (CWE-434).
        if not (data[:4] == b"RIFF" and data[8:12] == b"WAVE"):
            raise MediaError(f"{item['id']}: not a WAV file")
        return data, None, None
    img = open_picture(item, data)
    out = io.BytesIO()
    if op == "webp":
        # method=6 is the slowest, smallest encoder setting; output is deterministic for a
        # given Pillow version, which is why --check can compare bytes.
        img.convert("RGB").save(out, format="WEBP", quality=WEBP_QUALITY, method=6)
        return out.getvalue(), img.size[0], img.size[1]
    size = item.get("size")
    if not isinstance(size, int) or not 16 <= size <= 1024:
        raise MediaError(f"{item['id']}: logo size must be 16..1024")
    logo = img.convert("RGBA").resize((size, size), Image.LANCZOS)
    logo.save(out, format="PNG", optimize=True)
    return out.getvalue(), size, size


def build(check_only: bool) -> int:
    """Process every item. With ``check_only`` nothing is written and stale files are reported."""
    spec = json.loads(SOURCE_LIST.read_text(encoding="utf-8"))
    items = spec.get("items", [])
    seen: set[str] = set()
    records = []
    stale = []
    for item in items:
        ident = item.get("id", "")
        if not ITEM_ID.match(str(ident)) or ident in seen:
            raise MediaError(f"bad or repeated id: {ident!r}")
        seen.add(ident)
        if item.get("op") not in ALLOWED_OPS or not OUT_NAME.match(str(item.get("out", ""))):
            raise MediaError(f"{ident}: unknown op or unsafe output name")
        rel, data = read_source(item)
        source_digest = sha256_bytes(data)
        verified = check_against_run(item, rel, source_digest)
        payload, width, height = render(item, data)
        out_path = MEDIA_DIR / item["out"]
        # SECURITY: the output name passed the allow-list; this is the second, structural check.
        if not inside(out_path.parent, MEDIA_DIR):
            raise MediaError(f"{ident}: output would leave assets/media")
        if check_only:
            if not out_path.is_file() or out_path.read_bytes() != payload:
                stale.append(item["out"])
        else:
            MEDIA_DIR.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
        record = {
            "id": ident,
            "file": item["out"],
            "bytes": len(payload),
            "sha256": sha256_bytes(payload),
            "source": rel.as_posix(),
            "source_sha256": source_digest,
            "source_checked_against_run_manifest": verified,
            "identical_to_source": payload == data,
        }
        if item.get("run"):
            record["run"] = item["run"]
        if width is not None:
            record["width"], record["height"] = width, height
        for key in ("alt", "transcript"):
            if item.get(key):
                record[key] = item[key]
        records.append(record)
    manifest_text = json.dumps(
        {
            "note": "Written by sites2/tools/media.py from sites2/src/media.json. Do not edit by hand.",
            "items": records,
        },
        indent=2,
        ensure_ascii=False,
    ) + "\n"
    if check_only:
        if not MANIFEST.is_file() or MANIFEST.read_text(encoding="utf-8") != manifest_text:
            stale.append("manifest.json")
        if stale:
            print("media.py: stale or missing: " + ", ".join(stale), file=sys.stderr)
            return 1
        print(f"media.py: {len(records)} items up to date")
        return 0
    MANIFEST.write_text(manifest_text, encoding="utf-8")
    total = sum(r["bytes"] for r in records)
    print(f"media.py: wrote {len(records)} items, {total / 1024:.0f} KiB, "
          f"{sum(1 for r in records if r['source_checked_against_run_manifest'])} checked against run manifests")
    return 0


def main() -> int:
    """Parse the arguments and run. Returns the process exit code."""
    parser = argparse.ArgumentParser(description="Make the web copies of the media shown on sites2.")
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 if a web copy or the manifest is stale")
    try:
        args = parser.parse_args()
    except SystemExit:
        return 2
    try:
        return build(args.check)
    except MediaError as exc:
        print(f"media.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
