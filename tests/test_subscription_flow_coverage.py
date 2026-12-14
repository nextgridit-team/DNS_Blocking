"""The Subscription Flow is the page's only account of where the bytes come from.

It named three of the tree's five generated roots, so a reader could not tell
that `tunneling/` is rebuilt by the daily run, nor that a `hardening/` list may
legitimately be older than the rest. These tests hold the flow to the policy's
own root list (`tests/test_repo_size_policy.py::GENERATED_ROOTS`) and to what
the daily publisher script actually runs, so adding a sixth tree, or moving one
between schedules, has to be reflected here.

The diagram needs more than the root names: the *verb* and the *cadence* they
hang off are what a reader takes away. Node 1 once listed `rpz/ tunneling/` under
a single "builds and validates", which claimed the validator reads a tree it
never opens, and an earlier revision of this fix dropped its "daily" line so
nothing visible said the four-tree run repeats. Both are graded on the drawn
lines, in order, rather than by substring presence.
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

#: Roots `scripts/validate_lists.py` reads. It never mentions `tunneling/` or
#: `hardening/`, so "builds and validates" can only be said of these three.
VALIDATED_ROOTS = {"services", "security", "rpz"}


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


def diagram_node_one_lines() -> list:
    """The visible text of the diagram's Publisher node, one string per line."""
    from html import unescape

    svg = DIAGRAM.read_text(encoding="utf-8")
    block = svg.split("<!-- 1. Publisher -->", 1)[1].split("<!-- 2.", 1)[0]
    return [unescape(re.sub(r"\s+", " ", t)).strip() for t in re.findall(r"<text[^>]*>([^<]*)</text>", block)]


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


def test_the_diagram_does_not_extend_validation_to_tunneling():
    """`validate_lists.py` never mentions tunneling/, so the picture must not claim it does.

    The verb and the object it governs sit on adjacent lines in this diagram, so a
    substring check passes a node whose "builds and validates" line is followed by
    `rpz/ tunneling/` — which reads as validating tunneling.
    """
    validator = (REPO_ROOT / "scripts" / "validate_lists.py").read_text(encoding="utf-8")
    assert "tunneling" not in validator, (
        "validate_lists.py now mentions tunneling/; the diagram (and the flow prose) "
        "may say the validator covers it"
    )

    lines = diagram_node_one_lines()
    validated = [line for line in lines if "validat" in line]
    assert validated, f"the diagram no longer uses the word validate: {lines}"
    roots = set()
    for line in lines[lines.index(validated[0]):]:
        if "refreshes" in line or "tunneling" in line:
            break
        roots |= set(re.findall(r"\b([a-z_]+)/", line))
    assert roots and roots <= VALIDATED_ROOTS, (
        f"the diagram puts {sorted(roots)} under 'builds and validates', but the "
        f"validator covers services/, security/ and rpz/ only"
    )

    tunneling = [line for line in lines if "tunneling/" in line]
    assert len(tunneling) == 1, f"the diagram names tunneling/ on {len(tunneling)} lines: {lines}"
    assert re.search(r"\b(refreshes|refreshed|updates|rebuilt)\b", tunneling[0]), (
        f"tunneling/ has no verb of its own: {tunneling[0]!r} - it inherits whatever "
        f"the line above says"
    )


def test_the_diagram_keeps_the_daily_cadence_in_its_visible_text():
    """A cadence that survives only in `<desc>` is invisible to the reader looking at the picture."""
    lines = diagram_node_one_lines()
    daily = [line for line in lines if "daily" in line]
    assert daily, (
        f"the diagram's Publisher node no longer says the build is daily: {lines}"
    )
    assert not any("hardening" in line for line in daily), (
        f"the Publisher node calls hardening/ daily: {daily} - it runs on its own "
        f"crons (update_twisted.yml, update_active_impersonation.yml), not update.sh"
    )
    assert any("hardening/" in line and "own schedule" in line for line in lines), (
        "the Publisher node dropped 'hardening/: own schedule', so a hardening list "
        "older than the rest reads as a broken publisher"
    )
