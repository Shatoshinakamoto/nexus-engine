#!/usr/bin/env python3
"""
File: scripts/research/uix25_studio_models_build.py

Purpose: builds the list of models that the Studio page offers to download (roadmap UIX-25):
claude-rust/core/model-shelf/studio-models.json. Every entry names exact files at a pinned commit with their size and
SHA-256, the folder the runtime looks in, and the licence in plain words. Prints the SHA-256 of the written file;
claude-rust/core/src/hub_studio.rs pins that digest (STUDIO_MODELS_SHA256), so the app refuses an edited list.

Inputs: the ENTRIES list below (reviewed by hand) and scripts/real/models.lock.json (reviewed pins: repository, commit,
size, and SHA-256 or Git blob id per file). Small files have only a Git blob id there, so they are fetched once here,
checked against that id and hashed with SHA-256.
Outputs: the JSON file; its SHA-256 on stdout.
Security: https only, to huggingface.co, with default certificate checks (CWE-295); a fetched file must match the pinned Git
blob id before its SHA-256 is recorded, and is limited to 16 MiB (CWE-494, CWE-400). The Git blob id is SHA-1, which Git
fixes; the recorded SHA-256 is what the app checks. Nothing that is fetched is run or kept.
Dependencies: Python 3 standard library only.
Usage: python3 -I scripts/research/uix25_studio_models_build.py [--out PATH]
"""
import argparse
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "scripts/real/models.lock.json"
OUT = ROOT / "claude-rust/core/model-shelf/studio-models.json"
MAX_PLAIN = 16 << 20
SKIP = {"README.md"}

# (id in the lock file, folder below the runtime's models folder, group, title, what it is for)
ENTRIES = [
    ("sd-turbo", "sd-turbo", "pictures", "Fast pictures", "Makes a picture from words in one to four steps."),
    ("vit-nsfw-image", "safety/vit-nsfw-image", "pictures", "Picture safety check", "Checks every picture before it is shown. Needed to make pictures."),
    ("taesd", "taesd", "pictures", "Quick preview", "Shows a rough picture while the full one is still being made."),
    ("sd21-base", "sd21-base", "pictures", "Detailed pictures", "Takes more steps, and adds things to avoid and style add-ons."),
    ("instruct-pix2pix", "instruct-pix2pix", "pictures", "Change a picture with words", "Changes a picture that you already made, for example \"make it winter\"."),
    ("musicgen-small", "musicgen-small", "music", "Music", "Makes short pieces of music from a description."),
    ("vits-ljs", "vits-ljs", "speech", "Fast voice", "One English voice that speaks almost at once."),
    ("parler-tts-tiny", "parler-tts-tiny", "speech", "Described voice", "You describe the voice in words. Slower than the fast voice."),
    # UIX-39: the runtime uses the first folder, in the order of the alphabet, whose name starts with "whisper".
    ("whisper-base", "whisper-base", "speech", "Understand speech", "Turns what you say into text, for Dictate and Talk. Knows many languages."),
    ("whisper-tiny", "whisper-tiny", "speech", "Understand speech, small", "The same with more mistakes, for a slow computer. Not used when the other one is there."),
    # UIX-23: the runtime uses the first folder whose name starts with "trocr".
    ("trocr-base-printed", "trocr-base-printed", "text", "Text from a picture", "Reads printed text in a photo or a scan, line by line. It writes capital letters."),
]
# Licences that ask nothing of the person who runs the model. Every other one needs a tick in the app first.
FREE = {"mit", "apache-2.0"}
# What the others ask, in plain words, and where the licence text is.
TERMS = {
    "stabilityai-community": "Free for research and private use. A business must register with Stability AI first, and needs its paid licence above one million US dollars of yearly revenue.",
    "openrail++": "Free to use, also in a business. The licence lists uses that are not allowed, such as harming people or breaking the law.",
    "cc-by-nc-4.0": "Not for commercial use. Name Meta's MusicGen when you share what you made.",
}


def plain_sha256(repo: str, revision: str, path: str, size: int, blob: str) -> str:
    """SHA-256 of a small Hub file, after it matched its pinned size and Git blob id."""
    if size > MAX_PLAIN:
        raise SystemExit(f"{repo}/{path}: no SHA-256 in the lock file and larger than 16 MiB")
    url = f"https://huggingface.co/{repo}/resolve/{revision}/{urllib.parse.quote(path)}"
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - fixed https host
        data = r.read(MAX_PLAIN + 1)
    # SECURITY: the bytes must be the reviewed ones before their hash is trusted (CWE-494).
    if len(data) != size or hashlib.sha1(b"blob %d\0" % size + data, usedforsecurity=False).hexdigest() != blob:
        raise SystemExit(f"{repo}/{path}: does not match the pinned Git blob id")
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    ap.add_argument("--out", type=Path, default=OUT, help="where to write the list")
    args = ap.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))["models"]
    lock = lock if isinstance(lock, dict) else {m["id"]: m for m in lock}
    entries = []
    for mid, folder, group, title, why in ENTRIES:
        m = lock[mid]
        # One part per place the files come from: the Hub, and for the fast voice its dictionary on GitHub.
        parts: dict[tuple[str, str, str], list[dict]] = {}
        for f in m["files"]:
            if f["path"] in SKIP:
                continue
            gh = f.get("github")
            where = ("github", gh["repo"], gh["commit"]) if gh else ("huggingface", m["repo"], m["revision"])
            row = {"path": f["path"], "size": f["size"], "sha256": f.get("sha256") or plain_sha256(m["repo"], m["revision"], f["path"], f["size"], f["git_blob"])}
            if gh:
                row["remote"] = f.get("source_path", f["path"])
            parts.setdefault(where, []).append(row)
        licence = m["licence"]
        entries.append({
            "id": mid, "folder": folder, "group": group, "title": title, "why": why, "license": licence,
            "terms": None if licence in FREE else TERMS[licence],
            "parts": [{"source": s, "repo": r, "revision": c, "files": files} for (s, r, c), files in parts.items()],
        })
    text = json.dumps({"schema": 1, "entries": entries}, indent=1, ensure_ascii=False) + "\n"
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(hashlib.sha256(text.encode()).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
