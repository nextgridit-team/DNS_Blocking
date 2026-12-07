"""``services.json`` is gone, and nothing may quietly bring it back.

The 34 MB ``services.json`` at the repo root was last written on 2026-01-11 and
its generator (``scripts/build_services.py``) has been commented out of
``update.sh`` since; the only script that read the file, ``scripts/group_services.py``,
is itself unreferenced. Nothing consumed it, but ``update.yml`` still staged it on
every scheduled run, so every checkout carried the orphan and every run had to
hash it.

These tests keep the deletion honest: no workflow stages the path again, and the
tracked tree no longer carries it.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

#: The orphan that was deleted, relative to the repo root.
ORPHAN = "services.json"


def _tracked_files() -> set:
    """Return every path tracked in the index, so a re-add fails loudly."""
    out = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return {name for name in out.stdout.split("\0") if name}


def _workflow_texts() -> dict:
    return {path.name: path.read_text(encoding="utf-8") for path in WORKFLOWS.glob("*.yml")}


def test_orphan_is_not_in_the_tracked_tree():
    assert ORPHAN not in _tracked_files(), f"{ORPHAN} is tracked again"
    assert not (REPO_ROOT / ORPHAN).exists(), f"{ORPHAN} exists in the working tree"


def test_no_workflow_stages_the_orphan():
    for name, text in _workflow_texts().items():
        assert ORPHAN not in text, f"{name} still references {ORPHAN}"


def test_update_workflow_still_stages_the_published_trees():
    """Guard against the staging line being emptied instead of trimmed."""
    text = _workflow_texts()["update.yml"]
    assert "git add services/ security/ rpz/ README.md tunneling/" in text
