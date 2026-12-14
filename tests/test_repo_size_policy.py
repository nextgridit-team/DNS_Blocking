"""Repository size policy: generated feeds stay published, but bounded.

The pack reached 816 MiB because every scheduled run commits ~285 MiB of
regenerated feeds, and an earlier pipeline defect committed single blobs of up
to 97.7 MiB. ``PUBLISHING_POLICY.md`` records the decision for that
(issue #20): keep serving the feeds from ``main``, accept the existing pack, and
bound the future with a per-file cap and a small authored-content budget.

These tests pin the parts that a future edit could silently undo:

- the decision document exists and still states the cap,
- no tracked file exceeds the cap, and authored content stays small,
- every raw URL the README publishes still points at a tracked file.
"""

import re
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = REPO_ROOT / "PUBLISHING_POLICY.md"
README = REPO_ROOT / "README.md"

#: Ceiling for one tracked file. The largest is ``services/recommended/aggressive.txt``
#: and the tests below take that name from the tree, not from this comment, so the
#: policy text and the tree cannot drift apart. The regressions this guards against
#: were 41.8-97.7 MiB ``services/categories/phishing.txt`` blobs.
MAX_FILE_BYTES = 40 * 1024 * 1024

#: Ceiling for hand-maintained content: every tracked file outside the generated
#: roots, minus the build outputs committed at the repo root. The budget stops a
#: stray report dump from becoming tracked source; the build outputs have their own
#: ceiling below, because they grow with the number of published feeds.
MAX_AUTHORED_BYTES = 2 * 1024 * 1024

#: Roots the pipeline writes. Everything outside them is hand-maintained content,
#: except the root-level build outputs listed below.
GENERATED_ROOTS = ("services/", "security/", "rpz/", "tunneling/", "hardening/")

#: Generated files that live at the repo root rather than inside a layer root.
#: They are written by the build, so they are held to a size ceiling instead of
#: the authored-content budget.
GENERATED_FILES = ("feed_inventory.json",)

#: Ceiling for one generated root-level report. The per-feed inventory lists
#: every published feed with its checksum (~0.6 MiB at 1,400 feeds); a jump past
#: this means someone dumped a tree into it.
MAX_GENERATED_FILE_BYTES = 2 * 1024 * 1024

#: Raw-URL shape the README hands to Pi-hole, AdGuard and Unbound users.
RAW_URL = re.compile(r"https://raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/[^/\s]+/([^\s)\]]+)")


def _tracked_files() -> dict:
    """Return ``{path: byte size}`` for every file in the committed tree."""
    result = subprocess.run(
        ["git", "ls-tree", "-r", "-l", "HEAD"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = {}
    for line in result.stdout.splitlines():
        meta, _, path = line.partition("\t")
        fields = meta.split()
        if len(fields) < 4 or fields[1] != "blob":
            continue
        tracked[path] = int(fields[3])
    return tracked


def test_policy_document_records_the_decision():
    assert POLICY.is_file(), "the repository has no PUBLISHING_POLICY.md"
    text = POLICY.read_text(encoding="utf-8")
    for marker in ("## Decision", "Acceptance note", "Revisit triggers", "40 MiB"):
        assert marker in text, f"policy no longer states: {marker}"


def test_readme_links_the_publishing_policy():
    text = README.read_text(encoding="utf-8")
    assert "PUBLISHING_POLICY.md" in text, "README does not link the publishing policy"


def policy_section() -> str:
    """The numbered rules of the policy, sliced by their own headings."""
    text = POLICY.read_text(encoding="utf-8")
    start = text.index("## The policy")
    end = text.find("\n## ", start + 1)
    return text[start:] if end == -1 else text[start:end]


def largest_tracked_file() -> str:
    tracked = _tracked_files()
    return max(tracked, key=lambda path: tracked[path])


def test_the_policy_names_the_largest_tracked_file_that_actually_is_largest():
    """Rule 2's file name is a claim about the tree, so read it from the tree.

    The rule said "today's largest is `aggressive.txt` at 26.9 MiB" while the file
    measured 26.7 MiB, and nothing compared the two. The name stays in the prose
    (it tells a reader what the cap is defending); the size does not, and this test
    is what keeps the name honest when a bundle overtakes it.
    """
    largest = largest_tracked_file()
    claim = f"is `{largest}`"
    assert claim in policy_section(), (
        f"the policy's largest-file claim does not name the largest tracked file "
        f"({largest}); re-measure with the commands under 'How to re-measure'"
    )


def test_the_policy_states_the_exclusion_its_budget_actually_applies():
    """The documented authored set and the enforced one have to be the same set.

    Rule 3 read "authored content (everything outside the five generated roots)",
    which includes the root build outputs — 2.07 MiB at the time of writing, so the
    rule as written was already violated while the test passed. The test excludes
    those outputs; the prose now has to say so, and to name them.
    """
    rules = policy_section()
    tracked = _tracked_files()
    for path in GENERATED_FILES:
        assert path in tracked, f"{path} is excluded from the budget but is not tracked"
        assert f"`{path}`" in rules, (
            f"the budget excludes {path} but the policy never names it"
        )
    assert "excluding" in rules and "build outputs" in rules, (
        "the policy no longer distinguishes build outputs from hand-maintained content"
    )


def test_no_rule_quotes_a_measurement_it_cannot_keep_current():
    """Rule figures must be caps. Measurements belong in the dated, pinned block."""
    rules = policy_section()
    figures = set(re.findall(r"([\d.]+) ?MiB", rules))
    caps = {str(MAX_FILE_BYTES // 1048576), str(MAX_AUTHORED_BYTES // 1048576)}
    stale = sorted(figures - caps)
    assert not stale, (
        "the rules quote measurement(s) that drift with every commit: "
        f"{stale} MiB; put them under 'Measured state at the decision' instead"
    )


def rule(number: int) -> str:
    """One numbered rule from the policy, sliced by its own number."""
    items = re.split(r"\n(?=\d+\. )", policy_section())
    for item in items:
        if item.lstrip().startswith(f"{number}. "):
            return item
    raise AssertionError(f"the policy has no rule {number}")


def test_each_rule_states_the_cap_it_is_about():
    """Rule 2 states the per-file cap, rule 3 the hand-maintained one, and only.

    ``test_no_rule_quotes_a_measurement_it_cannot_keep_current`` is a subset check
    (every figure in the rules is one of the caps), so it cannot tell the two caps
    apart: swapping rule 3's ``2 MiB`` for ``40 MiB`` keeps that test green while
    the rule now states the wrong ceiling for what it governs. This binds each cap
    to the rule that quotes it.
    """
    per_file = f"**{MAX_FILE_BYTES // 1048576:.0f} MiB**"
    hand = f"**{MAX_AUTHORED_BYTES // 1048576:.0f} MiB**"
    assert per_file in rule(2), f"rule 2 (per-file cap) does not state {per_file}"
    assert hand in rule(3), f"rule 3 (hand-maintained cap) does not state {hand}"
    assert hand not in rule(2), f"rule 2 states the hand-maintained cap {hand}"
    assert per_file not in rule(3), f"rule 3 states the per-file cap {per_file}"


def test_no_tracked_file_exceeds_the_size_cap():
    oversized = {
        path: size for path, size in _tracked_files().items() if size > MAX_FILE_BYTES
    }
    assert not oversized, (
        "tracked file(s) above the 40 MiB cap from PUBLISHING_POLICY.md: "
        + ", ".join(f"{p} ({s / 1048576:.1f} MiB)" for p, s in sorted(oversized.items()))
    )


def test_authored_content_stays_within_budget():
    authored = {
        path: size
        for path, size in _tracked_files().items()
        if not path.startswith(GENERATED_ROOTS) and path not in GENERATED_FILES
    }
    total = sum(authored.values())
    assert total <= MAX_AUTHORED_BYTES, (
        f"authored content is {total / 1048576:.2f} MiB, budget is "
        f"{MAX_AUTHORED_BYTES / 1048576:.0f} MiB; largest: "
        + ", ".join(
            f"{p} ({s / 1024:.0f} KiB)"
            for p, s in sorted(authored.items(), key=lambda item: -item[1])[:3]
        )
    )


def test_generated_feeds_are_still_tracked():
    """The published layers must stay in git; untracking them unpublishes them."""
    tracked = _tracked_files()
    for root in GENERATED_ROOTS:
        published = [path for path in tracked if path.startswith(root)]
        assert published, f"nothing tracked under {root}/ - that layer is unpublished"


@pytest.mark.parametrize(
    "url_path",
    sorted(set(RAW_URL.findall(README.read_text(encoding="utf-8")))),
)
def test_readme_raw_urls_resolve_to_tracked_files(url_path: str):
    tracked = _tracked_files()
    assert url_path in tracked, f"README publishes {url_path}, which is not in the tree"


def test_generated_root_reports_are_tracked_and_within_their_ceiling():
    """An untracked inventory would skip the ceiling and silently unpublish evidence."""
    tracked = _tracked_files()
    missing = [path for path in GENERATED_FILES if path not in tracked]
    assert not missing, (
        "generated report(s) missing from the tree: "
        + ", ".join(missing)
        + " - add them in update.sh or the ceiling below never applies"
    )
    oversized = {
        path: tracked[path]
        for path in GENERATED_FILES
        if path in tracked and tracked[path] > MAX_GENERATED_FILE_BYTES
    }
    assert not oversized, f"generated report too large: {oversized}"
