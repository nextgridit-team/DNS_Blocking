"""A workflow may only test events it actually declares.

`subdomains.yml` declared `on: workflow_dispatch` and then gated its only job
on `github.event.workflow_run.conclusion == 'success'` — an event it could
never receive. Half of that condition was unreachable, which is what let the
workflow rot unnoticed: nobody could see that it was dead by reading the
trigger block, and nothing tested the two against each other.

These tests read the `on:` block without a YAML dependency (the pipeline venv
carries only `requests`) and check that every event the workflow tests is one
it declares.
"""

import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

#: `github.event_name == 'schedule'` and similar equality tests.
EVENT_NAME_RE = re.compile(r"github\.event_name\s*==\s*'([a-z_]+)'")
#: Reads a field of an event payload, e.g. `github.event.workflow_run.head_sha`.
EVENT_FIELD_RE = re.compile(r"github\.event\.([a-z_]+)")


def _workflow_paths() -> list:
    return sorted(WORKFLOWS.glob("*.yml"))


def declared_triggers(text: str) -> set:
    """Return the trigger names of a workflow's top-level ``on:`` block."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^on:", line)), None)
    if start is None:
        return set()

    inline = lines[start].split(":", 1)[1].split("#", 1)[0].strip()
    if inline:
        # `on: [push, pull_request]` or `on: push`
        return {name.strip() for name in inline.strip("[]").split(",") if name.strip()}

    triggers = set()
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and not line.startswith("\t"):
            break  # next top-level key
        match = re.match(r"^  ([A-Za-z_]+):", line)
        if match:
            triggers.add(match.group(1))
    return triggers


def test_every_workflow_declares_a_trigger():
    for path in _workflow_paths():
        assert declared_triggers(path.read_text(encoding="utf-8")), f"{path.name}: no trigger"


def test_event_conditions_reference_declared_triggers():
    for path in _workflow_paths():
        text = path.read_text(encoding="utf-8")
        triggers = declared_triggers(text)
        for trigger in EVENT_NAME_RE.findall(text):
            assert trigger in triggers, (
                f"{path.name} tests github.event_name == '{trigger}' "
                f"but declares only {sorted(triggers)}"
            )
        # `github.event` carries the payload of the event that started the run;
        # a field of an event that is never declared can only ever be empty.
        payload_events = {name for name in EVENT_FIELD_RE.findall(text) if name != "inputs"}
        for event in payload_events:
            assert event in triggers or event == "repository", (
                f"{path.name} reads github.event.{event} "
                f"but declares only {sorted(triggers)}"
            )
