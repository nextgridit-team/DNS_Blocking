"""The pull-request gate: compile, workflow lint, tests.

The repository had no workflow that ran on a push or a pull request at all, so
nothing checked that a new script compiles or that a workflow file is valid:
both only surfaced when a scheduled run failed in production. These tests pin
the gate itself (``.github/workflows/ci.yml``) and prove each check bites.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
CI_WORKFLOW = WORKFLOWS / "ci.yml"
LINT_SCRIPT = REPO_ROOT / "scripts" / "lint_workflows.py"


def actionlint_binary():
    """Return the actionlint executable for this machine, if any."""
    override = os.environ.get("ACTIONLINT_BIN")
    candidate = override or shutil.which("actionlint")
    if candidate and Path(candidate).exists():
        return candidate
    return None


def run_lint(paths=(), binary=None):
    env = dict(os.environ)
    if binary is not None:
        env["ACTIONLINT_BIN"] = binary
    return subprocess.run(
        [sys.executable, str(LINT_SCRIPT), *map(str, paths)],
        capture_output=True,
        text=True,
        env=env,
    )


def test_ci_workflow_gates_every_push_and_pull_request():
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "push:" in text
    assert "pull_request:" in text
    assert "compileall" in text
    assert "scripts/lint_workflows.py" in text
    assert "pytest" in text


def test_compileall_rejects_a_syntax_error(tmp_path):
    broken = tmp_path / "broken.py"
    broken.write_text("def broken(:\n    pass\n", encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", str(broken)],
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0


def test_lint_script_fails_closed_when_actionlint_is_missing(tmp_path):
    result = run_lint(binary=str(tmp_path / "no-such-actionlint"))

    assert result.returncode == 2
    assert "actionlint" in (result.stderr + result.stdout).lower()


def test_shipped_workflows_pass_the_lint():
    binary = actionlint_binary()
    if binary is None:
        pytest.skip("actionlint is not installed; CI installs it before this test")

    result = run_lint(binary=binary)

    assert result.returncode == 0, result.stdout + result.stderr


def test_deliberately_broken_workflow_is_caught(tmp_path):
    binary = actionlint_binary()
    if binary is None:
        pytest.skip("actionlint is not installed; CI installs it before this test")

    broken = tmp_path / "broken.yml"
    # A job without `runs-on` cannot be scheduled; actionlint rejects it.
    broken.write_text(
        "name: broken\non: push\njobs:\n  build:\n    steps:\n      - run: echo hi\n",
        encoding="utf-8",
    )

    result = run_lint([broken], binary=binary)
    output = result.stdout + result.stderr

    assert result.returncode != 0
    assert "runs-on" in output
