#!/usr/bin/env python3
"""Run the same validation and evidence collection as validate-all.py."""
from pathlib import Path
import runpy


if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).with_name("validate-all.py")), run_name="__main__")
