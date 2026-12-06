#!/usr/bin/env python3
"""Lint GitHub Actions workflow files with actionlint.

A malformed workflow is invisible until a scheduled run fails: GitHub accepts
the push, shows the workflow in the Actions tab and only then refuses to start
it. ``update.yml`` and friends were never linted at all, and no workflow ran on
a pull request, so a bad edit reached main untouched.

Usage:
    python scripts/lint_workflows.py [PATH ...]

With no paths the repository's ``.github/workflows`` directory is linted. The
actionlint binary is taken from ``$ACTIONLINT_BIN`` when set, else from PATH.
Exits non-zero when a workflow is invalid, and 2 when actionlint is missing so
a broken gate fails closed instead of passing silently.
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
DESCRIPTION = "Lint GitHub Actions workflow files with actionlint."
INSTALL_HINT = (
    "install it from https://github.com/rhysd/actionlint/releases "
    "or point $ACTIONLINT_BIN at the binary"
)


def find_actionlint() -> Optional[str]:
    """Return the actionlint executable to run, if one is available."""
    override = os.environ.get("ACTIONLINT_BIN")
    if override:
        return override
    return shutil.which("actionlint")


def expand_targets(paths: List[str]) -> List[str]:
    """Turn directories into the workflow files they contain."""
    files: List[str] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = sorted(path.glob("*.yml")) + sorted(path.glob("*.yaml"))
            files.extend(str(item) for item in found)
        else:
            files.append(raw)
    return files


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument(
        "paths",
        nargs="*",
        help="workflow files or directories to lint (default: .github/workflows)",
    )
    args = parser.parse_args(argv)

    binary = find_actionlint()
    if not binary or not Path(binary).exists():
        print(f"actionlint not found ({binary or 'not on PATH'}); {INSTALL_HINT}", file=sys.stderr)
        return 2

    targets = args.paths or [str(DEFAULT_WORKFLOWS_DIR)]
    files = expand_targets(targets)
    if not files:
        print(f"No workflow files found in {', '.join(targets)}", file=sys.stderr)
        return 2

    print(f"Linting {len(files)} workflow file(s) with {binary}")
    result = subprocess.run(
        [binary, "-no-color", *files],
        capture_output=True,
        text=True,
    )

    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)

    if result.returncode != 0:
        print("actionlint found workflow problems.", file=sys.stderr)
    else:
        print("All workflow files are valid.")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
