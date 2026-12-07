"""The repo ignores its own caches, virtualenvs and the agent scratch directory.

Without a tracked ``.gitignore`` the working tree was permanently dirty: every
test run left ``scripts/__pycache__/`` and ``tests/__pycache__/`` untracked, and
``.agent-work/`` was hidden only by a local ``.git/info/exclude`` entry that a
fresh clone does not inherit.
"""

import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
GITIGNORE = REPO_ROOT / ".gitignore"

#: Patterns the ignore file must carry, per the issue.
REQUIRED_PATTERNS = ("__pycache__/", "*.pyc", ".pytest_cache/", ".venv*/", ".agent-work/")

#: Paths that must be ignored, with the artefact that creates each one.
IGNORED_PATHS = (
    "scripts/__pycache__/generator.cpython-314.pyc",
    "tests/__pycache__/test_gitignore.cpython-314-pytest-9.2.0.pyc",
    "scripts/generator.pyc",
    ".pytest_cache/v/cache/lastfailed",
    ".pytest_cache/CACHEDIR.TAG",
    ".venv/pyvenv.cfg",
    ".venv/bin/python",
    ".agent-work/venv/pyvenv.cfg",
)

#: Real source that must stay visible, so the ignore file cannot be over-broad.
TRACKED_PATHS = (
    "scripts/generator.py",
    "tests/test_gitignore.py",
    "update.sh",
    "requirements.txt",
)


def _patterns() -> list:
    """Return the non-comment, non-blank lines of the root ``.gitignore``."""
    return [
        line.strip()
        for line in GITIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_gitignore_exists_at_repo_root():
    assert GITIGNORE.is_file(), "the repo root has no .gitignore"


@pytest.mark.parametrize("pattern", REQUIRED_PATTERNS)
def test_gitignore_declares_required_pattern(pattern):
    assert pattern in _patterns(), f"{pattern} missing from .gitignore"


@pytest.fixture(scope="module")
def scratch_repo(tmp_path_factory):
    """A throwaway git repo that uses the repo's own ignore file."""
    path = tmp_path_factory.mktemp("ignore-check")
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    (path / ".gitignore").write_text(GITIGNORE.read_text(encoding="utf-8"), encoding="utf-8")
    for name in IGNORED_PATHS + TRACKED_PATHS:
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x\n", encoding="utf-8")
    return path


def test_untracked_caches_and_venvs_are_ignored(scratch_repo: Path):
    result = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=scratch_repo,
        capture_output=True,
        text=True,
        check=True,
    )
    reported = {
        line[3:].strip()
        for line in result.stdout.splitlines()
        if line.startswith("?? ")
    }
    assert not (reported & set(IGNORED_PATHS)), f"still untracked: {sorted(reported)}"


def test_real_sources_stay_visible(scratch_repo: Path):
    result = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=scratch_repo,
        capture_output=True,
        text=True,
        check=True,
    )
    reported = {line[3:].strip() for line in result.stdout.splitlines()}
    missing = set(TRACKED_PATHS) - reported
    assert not missing, f"swallowed by .gitignore: {sorted(missing)}"


def test_working_tree_has_no_untracked_cache_artefacts():
    """The issue's own verify block: a clean status after a local test run."""
    result = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    offenders = [
        line[3:].strip()
        for line in result.stdout.splitlines()
        if line.startswith("?? ")
        and any(marker in line for marker in ("__pycache__", ".pytest_cache", ".venv", ".agent-work"))
    ]
    assert not offenders, f"cache artefacts untracked in the working tree: {offenders}"
