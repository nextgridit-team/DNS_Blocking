"""The publish job must declare which questions it cannot ask on its runner.

`update.yml` publishes from the Nexus runner. That machine deliberately has no
Docker socket — it holds a push token, and a self-hosted runner is not a place
to run containers a feed could get into — and its checkout is depth 1. Two of
the suite's questions cannot be answered there: handing published zones to a
real Unbound, and proving a rollback pin's commit is on `main`'s history.

On 2026-12-13 the scheduled publish run failed on both — for a correct pin and
for seventeen loadable zones — and the failure-tracking issue it opened said in
its own body that nothing required had failed. Excluding those cases from the
publish job is the fix; these cases keep the exclusion honest:

* a docker case that is not marked `docker` would run on the publisher and fail
  it, so the marker is checked against the code that actually shells out;
* the marker has to be registered, or `-m "not docker"` is a warning away from
  running everything;
* someone has to still ask the excluded questions, so `ci.yml` must not filter
  them out.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS = REPO_ROOT / "tests"
PUBLISH_WORKFLOW = REPO_ROOT / ".github/workflows/update.yml"
CI_WORKFLOW = REPO_ROOT / ".github/workflows/ci.yml"

NOT_DOCKER = r'pytest[^\n]*-m\s+["\']?not docker'


def _marked_docker(node: ast.FunctionDef) -> bool:
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if ast.unparse(target).endswith("mark.docker"):
            return True
    return False


def _uses_docker(node: ast.FunctionDef) -> bool:
    """Does this case hand ``docker`` to something, rather than mention it?

    Only a string constant counts, and the docstring is skipped, so prose about
    Docker does not make a case docker-dependent.
    """
    docstring = ast.get_docstring(node) or ""
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            if child.value == docstring:
                continue
            if child.value == "docker":
                return True
    return False


def _docker_cases():
    marked, unmarked = [], []
    for path in sorted(TESTS.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
                continue
            if not _uses_docker(node):
                continue
            where = f"{path.name}::{node.name}"
            (marked if _marked_docker(node) else unmarked).append(where)
    return marked, unmarked


def test_every_docker_case_carries_the_marker():
    marked, unmarked = _docker_cases()
    assert marked, "the scan found no docker cases at all, so it is checking nothing"
    assert not unmarked, (
        "these cases invoke `docker` but are not marked `docker`, so the publish "
        "job on the runner without a Docker daemon will run them and fail: "
        + ", ".join(unmarked)
    )


def test_the_marker_is_registered():
    config = (REPO_ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert re.search(r"^\s*docker:", config, re.MULTILINE), (
        "pytest.ini must register the `docker` marker; an unregistered -m filter "
        "is a warning, not a filter"
    )


def test_the_publish_job_excludes_the_marker_and_says_why():
    workflow = PUBLISH_WORKFLOW.read_text(encoding="utf-8")
    assert re.search(NOT_DOCKER, workflow), (
        "update.yml must run the suite with -m 'not docker' on the runner that has none"
    )
    assert "no Docker daemon" in workflow or "no Docker socket" in workflow, (
        "the exclusion must say why it exists, or the next reader will delete it"
    )


def test_the_publisher_checks_out_the_commit_graph():
    """The pin check needs ancestry, which a depth-1 checkout cannot answer.

    `merge-base --is-ancestor` exits 1 both for "not an ancestor" and for "the
    graph stops before I can tell", and on a reused runner workspace the pinned
    object can outlive the commits around it. Fetching commits and trees costs
    little next to the feed blobs and makes the verdict real.
    """
    workflow = PUBLISH_WORKFLOW.read_text(encoding="utf-8")
    checkout = workflow.split("- name: Checkout repository", 1)[1].split("- name:", 1)[0]
    assert re.search(r"fetch-depth:\s*0", checkout), (
        "update.yml must fetch full history (fetch-depth: 0) so the rollback-pin "
        "ancestry question is answerable on the publisher"
    )
    assert "filter: blob:none" in checkout, (
        "full history must come without the feed blobs, or the checkout pays for "
        "the gigabytes the logs live in"
    )


def test_ci_still_asks_the_excluded_questions():
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "pytest" in workflow
    assert not re.search(NOT_DOCKER, workflow), (
        "ci.yml is where the docker cases are actually asked; it must not filter them"
    )
