"""``scripts/generator.py`` is the only blocklist builder in the tree.

Before DNSB-017 four scripts overlapped it: ``build_services.py`` and
``service_list_generator.py`` were commented out of ``update.sh``, a fifth
(``create_service_categories.sh``) was still driven by the manual
``build_service_cats.yml`` workflow, and ``group_services.py`` read a file that
had already been deleted. None of them was reachable from the pipeline, but the
workflow was: dispatching it truncated the published
``services/categories/*.txt`` files, because it builds them from a flat
``services/*.txt`` layout that has not existed for months.

These tests keep the cleanup honest — the dead scripts cannot come back, and a
new unreferenced script fails CI instead of rotting in the tree. Parsing is
textual, like the other workflow tests: the pipeline venv carries no YAML
library.
"""

import re
import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
UPDATE_SCRIPT = REPO_ROOT / "update.sh"

#: This file, which mentions the dead names on purpose. Excluded from the sweep.
SELF = Path(__file__).resolve()

#: Removed builders and the workflow that drove the last one of them.
DEAD_SCRIPTS = (
    "build_services.py",
    "service_list_generator.py",
    "build_categories.sh",
    "create_service_categories.sh",
    "group_services.py",
)
DEAD_WORKFLOW = "build_service_cats.yml"

#: Directories that are not part of the shipped tree.
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache"}

#: A commented-out shell step, e.g. "#python scripts/build_services.py".
COMMENTED_STEP = re.compile(r"^\s*#\s*(?:python3?|bash|sh|\./scripts/|\./update\.sh)\b")


def _tracked_files() -> set:
    """Return every path tracked in the index."""
    out = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return {name for name in out.stdout.split("\0") if name}


def _shipped_texts() -> list:
    """Return ``(path, text)`` for every text file in the shipped tree."""
    texts = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or path.resolve() == SELF:
            continue
        if SKIP_DIRS.intersection(path.parts) or path.name == "ISSUES.md":
            continue
        try:
            texts.append((path, path.read_text(encoding="utf-8")))
        except (UnicodeDecodeError, OSError):
            continue
    return texts


def test_dead_scripts_are_gone_from_the_tree_and_the_index():
    tracked = _tracked_files()
    for name in DEAD_SCRIPTS:
        assert not (SCRIPTS / name).exists(), f"scripts/{name} is back in the working tree"
        assert f"scripts/{name}" not in tracked, f"scripts/{name} is tracked again"


def test_dead_workflow_is_gone():
    assert not (WORKFLOWS / DEAD_WORKFLOW).exists(), f"{DEAD_WORKFLOW} is back"


def test_no_file_references_a_dead_script():
    for path, text in _shipped_texts():
        for name in DEAD_SCRIPTS:
            assert name not in text, f"{path.relative_to(REPO_ROOT)} still names {name}"


def test_update_script_has_no_commented_out_steps():
    for number, line in enumerate(
        UPDATE_SCRIPT.read_text(encoding="utf-8").splitlines(), 1
    ):
        assert not COMMENTED_STEP.match(line), (
            f"update.sh:{number} is a commented-out pipeline step: {line.strip()}"
        )


def test_update_script_runs_the_single_builder():
    text = UPDATE_SCRIPT.read_text(encoding="utf-8")
    assert "python3 scripts/generator.py" in text
    builders = re.findall(r"^\s*python3?\s+scripts/(\S+)", text, re.MULTILINE)
    assert builders[0] == "generator.py", builders


def test_every_script_is_referenced_somewhere():
    """An unreferenced script is dead code, however small it looks."""
    texts = _shipped_texts()
    for script in sorted(SCRIPTS.glob("*")):
        if script.is_dir() or script.suffix not in {".py", ".sh"}:
            continue
        name = script.name
        referenced = any(
            name in text
            for path, text in texts
            if path.resolve() != script.resolve()
        )
        assert referenced, f"scripts/{name} is not referenced by anything"
