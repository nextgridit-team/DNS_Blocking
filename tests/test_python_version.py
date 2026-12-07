"""The repo declares one supported interpreter and CI reads it.

Before this test, ``update.yml`` and ``ci.yml`` each hard-coded
``python-version: '3.11'`` while the machine the pipeline is developed on ran
3.14, so a deprecation only the newer interpreter reports (``datetime.utcnow``)
was invisible to CI. ``.python-version`` is now the single source of truth.
"""

from pathlib import Path
import re


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))


def test_python_version_file_declares_a_concrete_interpreter():
    version = (REPO_ROOT / ".python-version").read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"3\.\d+", version), version


def test_every_workflow_reads_the_pinned_interpreter():
    assert WORKFLOWS, "no workflow files found"
    for workflow in WORKFLOWS:
        source = workflow.read_text(encoding="utf-8")
        if "actions/setup-python" not in source:
            continue
        assert "python-version-file: .python-version" in source, workflow.name
        assert not re.search(r"python-version:\s*['\"]?3\.\d+", source), workflow.name
