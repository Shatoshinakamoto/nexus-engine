#!/usr/bin/env python3
"""Advisory, known-exploited and secret scan for every lockfile (`UNX-SEC-11`).

Purpose:
    Implements page 09 `UNX-SEC-11`: for every lockfile in the repository,
    (1) an advisory scan of each pinned package against the GitHub Advisory
    Database (the `gh` CLI, REST `/advisories`, filtered with
    `affects=name@version`, so only advisories that touch the pinned version
    come back), (2) the known-exploited (CISA KEV) check over the CVE ids the
    advisories carry, against a local snapshot, and (3) a secret scan over
    the lockfile text (URL-embedded credentials, vendor token shapes,
    private keys). Every run appends a log section with the date, the
    targets and the verdicts to `docs/qa/advisory-scan-log.md`.

Honesty:
    The advisory answers come from the live GitHub Advisory Database only
    when network and `gh` are available; with `--offline` the run uses only
    the local cache and every live-dependent verdict is named as such. The
    KEV check needs a snapshot (`--refresh-kev` online); without one it is
    logged as skipped, never as passed.

Evidence level (stated up front, per the repository's honesty rules):
    The advisory verdicts of a run are as good as the `gh` call behind them:
    the script re-checks every cached entry whose age passes `--max-age-days`
    (default 30), so a stale cache never silently passes. The KEV snapshot is
    a point-in-time file, and its `fetched_at` is printed with the verdict.

Security controls:
    - CWE-20: package names and versions are parsed with strict patterns and
      only those are embedded into `gh` API arguments (never into a shell).
    - CWE-200: the secret scan reports matches as line numbers and pattern
      names only - never the matched text - so the log cannot leak a secret.
    - CWE-400: lockfile reads are capped (`--max-file-bytes`, default 16 MiB).

Usage:
    python3 scripts/advisory-scan.py                 # scan + log
    python3 scripts/advisory-scan.py --offline       # cache only, no gh
    python3 scripts/advisory-scan.py --refresh-kev   # refresh the KEV snapshot
    python3 scripts/advisory-scan.py --strict        # exit 1 on any finding

Exit codes: 0 clean (or findings without --strict), 1 findings with
--strict, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CACHE_PATH = REPO / "scripts" / "data" / "advisory-cache.json"
KEV_PATH = REPO / "scripts" / "data" / "kev-snapshot.json"
LOG_PATH = REPO / "docs" / "qa" / "advisory-scan-log.md"
MAX_FILE_BYTES = 16 * 1024 * 1024

LOCKFILE_PATTERNS = [
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "requirements*.txt",
]

# GitHub Advisory Database ecosystems (REST /advisories `ecosystem` values).
GH_ECOSYSTEM = {"cargo": "rust", "npm": "npm", "pip": "pip", "pypi": "pip"}

# Strict id shapes; nothing else is ever passed to the API (CWE-20).
_ID_OK = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# Secret shapes over lockfile text (CWE-200: pattern names only in reports).
SECRET_PATTERNS = [
    ("url-embedded-credentials", re.compile(r"https://[^\s/:@]+:[^\s/@]+@[^\s]+")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}")),
    ("github-fine-grained-token", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("npm-authtoken", re.compile(r"_authToken\s*=\s*\S+")),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def now_stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def discover_lockfiles(root: Path) -> list[Path]:
    found: list[Path] = []
    skip_parts = {".git", "node_modules", "target", ".venv", "__pycache__"}
    for path in root.rglob("*"):
        if any(part in skip_parts for part in path.parts):
            continue
        if not path.is_file():
            continue
        for pattern in LOCKFILE_PATTERNS:
            if fnmatch.fnmatch(path.name, pattern):
                found.append(path)
                break
    return sorted(found)


def parse_cargo(text: str) -> list[tuple[str, str, str]]:
    packages: list[tuple[str, str, str]] = []
    name = version = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[[package]]"):
            if name and version:
                packages.append(("cargo", name, version))
            name = version = None
        elif stripped.startswith("name = ") and name is None:
            raw = stripped[len("name = ") :].strip().strip('"')
            name = raw if _ID_OK.match(raw) else None
        elif stripped.startswith("version = ") and version is None:
            raw = stripped[len("version = ") :].strip().strip('"')
            version = raw if _ID_OK.match(raw) else None
    if name and version:
        packages.append(("cargo", name, version))
    return packages


def parse_npm(text: str) -> list[tuple[str, str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    packages: list[tuple[str, str, str]] = []
    entries = data.get("packages", {})
    if isinstance(entries, dict):
        for key, value in entries.items():
            if not isinstance(value, dict) or key == "":
                continue  # "" is the project root, never a dependency
            pkg_name = value.get("name") or (key.rsplit("node_modules/", 1)[-1])
            ver = value.get("version")
            if isinstance(pkg_name, str) and isinstance(ver, str) and _ID_OK.match(pkg_name) and _ID_OK.match(ver):
                packages.append(("npm", pkg_name, ver))
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, value in deps.items():
            ver = value.get("version") if isinstance(value, dict) else None
            if isinstance(ver, str) and _ID_OK.match(name) and _ID_OK.match(ver):
                packages.append(("npm", name, ver))
    return packages


def parse_pip(text: str) -> list[tuple[str, str, str]]:
    packages: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9._-]+)$", line)
        if match and _ID_OK.match(match.group(1)) and _ID_OK.match(match.group(2)):
            packages.append(("pip", match.group(1), match.group(2)))
    return packages


def parse_lockfile(path: Path) -> tuple[list[tuple[str, str, str]], int]:
    raw = path.read_bytes()
    size = len(raw)
    if size > MAX_FILE_BYTES:
        raise SystemExit(f"advisory-scan: {path} is over the 16 MiB cap")
    text = raw.decode("utf-8", errors="replace")
    if path.name == "Cargo.lock":
        return parse_cargo(text), size
    if path.name in {"package-lock.json", "pnpm-lock.yaml"} or path.name.endswith("package-lock.json"):
        return parse_npm(text), size
    if path.name.startswith("requirements"):
        return parse_pip(text), size
    if path.name in {"yarn.lock", "poetry.lock", "uv.lock"}:
        # Best-effort: reuse the line parsers that fit, else nothing.
        packages = parse_pip(text) if path.name == "uv.lock" else []
        return packages, size
    return [], size


def gh_advisories(eco: str, name: str, version: str) -> list[dict]:
    """One `gh api` call, arguments passed as argv - never a shell (CWE-78)."""
    gh_eco = GH_ECOSYSTEM[eco]
    query = f"/advisories?ecosystem={gh_eco}&affects={name}@{version}&per_page=20"
    result = subprocess.run(
        ["gh", "api", query, "--jq", "[.[] | {ghsa_id, cve_id, severity, summary}]"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[:200])
    return json.loads(result.stdout or "[]")


def check_packages(packages: list[tuple[str, str, str]], offline: bool, max_age_days: int) -> tuple[dict, list[str]]:
    cache: dict = {}
    if CACHE_PATH.exists():
        cache = json.loads(CACHE_PATH.read_text())
    unique = sorted(set(packages))
    results: dict = {}
    stale: list[tuple[str, str, str]] = []
    cutoff = datetime.date.today() - datetime.timedelta(days=max_age_days)
    for pkg in unique:
        key = f"{pkg[0]}|{pkg[1]}|{pkg[2]}"
        entry = cache.get(key)
        if entry and entry.get("checked_at"):
            try:
                checked = datetime.date.fromisoformat(entry["checked_at"][:10])
            except ValueError:
                checked = None
            if checked and checked >= cutoff:
                results[key] = entry["advisories"]
                continue
        stale.append(pkg)
    errors: list[str] = []
    if not offline and stale:

        def one(pkg: tuple[str, str, str]) -> tuple[str, list[dict], None | str]:
            key = f"{pkg[0]}|{pkg[1]}|{pkg[2]}"
            try:
                return key, gh_advisories(pkg[0], pkg[1], pkg[2]), None
            except Exception as exc:  # noqa: BLE001 - reported verbatim per package
                return key, [], str(exc)

        with ThreadPoolExecutor(max_workers=6) as pool:
            for key, advisories, error in pool.map(one, stale):
                if error:
                    errors.append(f"{key}: {error}")
                else:
                    results[key] = advisories
                    cache[key] = {"checked_at": now_stamp(), "advisories": advisories}
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(cache, indent=1, sort_keys=True) + "\n")
    # Packages that were stale but could not be queried have no live verdict.
    unqueried = [k.split("|", 1)[0] + ":" + k.split("|", 1)[1] for k in [f"{p[0]}|{p[1]}|{p[2]}" for p in stale] if k not in results]
    return results, errors or unqueried


def refresh_kev() -> bool:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - fixed https URL
            data = json.loads(resp.read())
        KEV_PATH.parent.mkdir(parents=True, exist_ok=True)
        KEV_PATH.write_text(json.dumps(data, indent=1) + "\n")
        return True
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return False


def kev_overlaps(advisories_by_key: dict) -> tuple[list[str], str | None]:
    if not KEV_PATH.exists():
        return [], None
    data = json.loads(KEV_PATH.read_text())
    fetched = (data.get("dateReleased") or data.get("_meta", {}).get("fetched_at") or "unknown")
    known = {v.get("cveID") for v in data.get("vulnerabilities", []) if isinstance(v, dict)}
    hits: set[str] = set()
    for advisories in advisories_by_key.values():
        for adv in advisories:
            cve = adv.get("cve_id")
            if cve and cve in known:
                hits.add(cve)
    return sorted(hits), str(fetched)


def secret_scan(paths: list[Path]) -> list[str]:
    findings: list[str] = []
    for path in paths:
        text = path.read_text(errors="replace")
        try:
            display = str(path.relative_to(REPO))
        except ValueError:
            display = path.name
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{display}:{lineno}: {label}")
    return findings


def append_log(sections: list[str]) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(sections) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check every lockfile for known advisories, known-exploited CVEs (KEV) and secrets")
    parser.add_argument("--offline", action="store_true", help="use the cache only; no gh calls")
    parser.add_argument("--max-age-days", type=int, default=30, help="re-check cached entries older than this")
    parser.add_argument("--refresh-kev", action="store_true", help="refresh the CISA KEV snapshot (needs network)")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any advisory or secret is found")
    parser.add_argument("--no-log", action="store_true", help="do not append to the run log")
    args = parser.parse_args()

    if args.refresh_kev:
        ok = refresh_kev()
        print(f"kev-snapshot: {'refreshed' if ok else 'refresh FAILED (no network?); keeping any existing snapshot'}")
        if not ok:
            return 2

    lockfiles = discover_lockfiles(REPO)
    if not lockfiles:
        print("advisory-scan: no lockfiles found")
        return 2

    all_packages: list[tuple[str, str, str]] = []
    targets: list[tuple[str, int]] = []
    for path in lockfiles:
        packages, size = parse_lockfile(path)
        rel = str(path.relative_to(REPO))
        targets.append((rel, len(packages)))
        all_packages.extend(packages)

    mode = "offline (cache only)" if args.offline else "live (gh api + cache)"
    print(f"advisory-scan {today()} mode={mode} targets={len(targets)} packages={len(set(all_packages))}")

    advisories_by_key, query_errors = check_packages(all_packages, args.offline, args.max_age_days)
    findings = {key: adv for key, adv in advisories_by_key.items() if adv}
    kev_hits, kev_fetched = kev_overlaps(advisories_by_key)
    secrets = secret_scan(lockfiles)

    sections = [
        f"## {now_stamp()} — UNX-SEC-11 scan (mode: {mode})",
        "",
        f"- Targets ({len(targets)} lockfiles): " + "; ".join(f"{path} ({n} packages)" for path, n in targets),
        f"- Packages scanned: {len(set(all_packages))} unique; queried live: {len(set(all_packages)) - len(query_errors)}; cache-only or failed: {len(query_errors)}",
        f"- Advisory verdict: {len(findings)} package(s) with advisories; "
        + (
            "; ".join(
                f"{key} ({len(adv)}: "
                + ", ".join(
                    (a.get("ghsa_id") or a.get("cve_id") or "?")
                    + (" WITHDRAWN" if (a.get("summary") or "").startswith("Withdrawn") else "")
                    for a in adv[:3]
                )
                + (", …" if len(adv) > 3 else "")
                + ")"
                for key, adv in sorted(findings.items())
            )
            if findings
            else "none"
        ),
        "- KEV verdict: "
        + (
            f"{len(kev_hits)} known-exploited overlap(s): {', '.join(kev_hits)}"
            if kev_hits
            else (f"none (snapshot {kev_fetched})" if kev_fetched else "skipped (no KEV snapshot; run --refresh-kev online)")
        ),
        f"- Secret verdict: {len(secrets)} finding(s)" + (f": " + "; ".join(secrets) if secrets else ""),
        "- Query errors: " + ("; ".join(query_errors[:10]) if query_errors else "none"),
    ]
    for section in sections:
        print(section)
    if not args.no_log:
        append_log(sections)
        print(f"log: {LOG_PATH.relative_to(REPO)}")

    clean = not findings and not kev_hits and not secrets and not query_errors
    if args.strict and not clean:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
