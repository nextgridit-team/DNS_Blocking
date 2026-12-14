"""The Subscription Flow is the page's only account of where the bytes come from.

It named three of the tree's five generated roots, so a reader could not tell
that `tunneling/` is rebuilt by the daily run, nor that a `hardening/` list may
legitimately be older than the rest. These tests hold the flow to the policy's
own root list (`tests/test_repo_size_policy.py::GENERATED_ROOTS`) and to what
the daily publisher script actually runs, so adding a sixth tree, or moving one
between schedules, has to be reflected here.
"""

from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

from test_repo_size_policy import GENERATED_ROOTS  # noqa: E402  (the policy's own root list)

README = REPO_ROOT / "README.md"
DIAGRAM = REPO_ROOT / "docs" / "media" / "subscription-flow.svg"
DAILY_BUILD = REPO_ROOT / "update.sh"


def flow_section() -> str:
    """The `## Subscription Flow` section, sliced on headings at line start."""
    text = README.read_text(encoding="utf-8")
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if re.match(r"^#{1,2}\s+Subscription Flow\s*$", line))
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"^#{1,6}\s", lines[i])),
        len(lines),
    )
    return "\n".join(lines[start:end])


def publisher_step() -> str:
    """The numbered Publisher step of the flow, sliced at its own boundary."""
    section = flow_section()
    start = section.index("1. **Publisher**")
    end = section.find("\n2. **", start)
    assert end != -1, "the flow no longer numbers its steps, so this test's slice is wrong"
    return section[start:end]


def test_the_flow_names_every_generated_root():
    """A tree the publisher writes but the flow omits is invisible to a subscriber."""
    section = flow_section()
    missing = [root.strip("/") for root in GENERATED_ROOTS if root.strip("/") not in section]
    assert not missing, (
        f"README's Subscription Flow does not mention {missing}; the tree publishes "
        f"{[r.strip('/') for r in GENERATED_ROOTS]} (see tests/test_repo_size_policy.py)"
    )


def test_the_publisher_step_says_hardening_is_not_rebuilt_on_the_daily_run():
    """`hardening/` has its own crons; calling it daily sends readers after a stale file."""
    step = publisher_step()
    assert "hardening/" in step, "the Publisher step no longer mentions hardening/"
    assert "own schedule" in step, (
        "the Publisher step does not say hardening/ follows its own schedule, so a "
        "hardening list older than the rest reads as a broken publisher"
    )


def test_the_daily_publisher_really_writes_tunneling_and_not_hardening():
    """The flow's schedule claims must match the script `update.yml` runs."""
    script = DAILY_BUILD.read_text(encoding="utf-8")
    run = set(re.findall(r"scripts/([a-z_]+)\.py", script))
    assert "generator" in run, "update.sh no longer runs scripts/generator.py"
    assert "tunneling" in run, (
        "update.sh no longer runs scripts/tunneling.py, so the flow's claim that the "
        "daily build refreshes tunneling/ is false"
    )
    assert "generate_twisted" not in run, (
        "update.sh now runs generate_twisted.py; hardening/ has become daily work and "
        "the flow's schedule wording must change with it"
    )


def test_the_diagram_lists_the_same_roots_as_the_policy():
    """The diagram is what most readers look at; it must not describe a smaller tree."""
    svg = DIAGRAM.read_text(encoding="utf-8")
    missing = [root.strip("/") for root in GENERATED_ROOTS if root.strip("/") + "/" not in svg]
    assert not missing, (
        f"docs/media/subscription-flow.svg does not name {missing}, so the picture "
        f"promises fewer published trees than the repo ships"
    )
