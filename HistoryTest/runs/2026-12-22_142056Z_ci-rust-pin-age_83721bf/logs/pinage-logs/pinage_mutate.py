"""Throwaway: change the workflow in ways it must never change and show that its test fails each time."""
import pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path("<checkout>")
WF = ".github/workflows/rust-pin-age.yml"
CASES = [
    ("unchanged", None, None),
    ("job may write", "      contents: read", "      contents: write"),
    ("extra permission", "      contents: read", "      contents: read\n      issues: write"),
    ("top level grants", "permissions: {}", "permissions: read-all"),
    ("pull_request_target", "  pull_request:\n", "  pull_request_target:\n"),
    ("push trigger", "  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n"),
    ("hourly schedule", '"17 6 * * 5"', '"17 * * * *"'),
    ("full hour", '"17 6 * * 5"', '"0 6 * * 5"'),
    ("two schedules", '    - cron: "17 6 * * 5"\n', '    - cron: "17 6 * * 5"\n    - cron: "17 6 * * 1"\n'),
    ("action by tag", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7"),
    ("second action", "    steps:\n", "    steps:\n      - uses: actions/cache@3d3c42e5aac5ba805825da76410c181273ba90b1\n"),
    ("token left on disk", "persist-credentials: false", "persist-credentials: true"),
    ("looser limit", "rust_toolchain.py freshness ||", "rust_toolchain.py freshness --max-age-days 365 ||"),
    ("saved manifest", "rust_toolchain.py freshness ||", "rust_toolchain.py freshness --manifest-file old.toml ||"),
    ("second command", '          exit "$code"', '          git push origin main\n          exit "$code"'),
    ("always green", '          exit "$code"', "          exit 0"),
    ("unknown is green", "            0) ;;", "            0|3) exit 0 ;;"),
    ("secret in the job", "        run: |", "        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n        run: |"),
    ("event text in the shell", "          code=0\n", '          code=0\n          echo "${{ github.head_ref }}"\n'),
    ("no time limit", "    timeout-minutes: 5", "    # timeout-minutes: 5"),
]
bad = 0
for name, old, new in CASES:
    with tempfile.TemporaryDirectory() as folder:
        repo = pathlib.Path(folder)
        (repo / ".github/workflows").mkdir(parents=True); (repo / "tests").mkdir(); (repo / "scripts").mkdir()
        text = (ROOT / WF).read_text(encoding="utf-8")
        if old is not None:
            assert old in text, name
            text = text.replace(old, new, 1)
        (repo / WF).write_text(text, encoding="utf-8")
        shutil.copy(ROOT / "tests/test_rust_pin_age_workflow.py", repo / "tests")
        shutil.copy(ROOT / "scripts/rust_toolchain.py", repo / "scripts")
        done = subprocess.run([sys.executable, "-m", "unittest", "tests.test_rust_pin_age_workflow"], cwd=repo,
                              text=True, capture_output=True, timeout=120)
        failed = sorted({line.split(" ")[1] for line in done.stderr.splitlines() if line.startswith(("FAIL:", "ERROR:"))})
        good = (done.returncode == 0) == (old is None)
        bad += not good
        print(f"{'ok  ' if good else 'BAD '} {name}: {'passes' if done.returncode == 0 else 'refused by ' + ', '.join(failed)}")
print("mutations:", len(CASES) - 1, "not caught:", bad)
sys.exit(1 if bad else 0)
