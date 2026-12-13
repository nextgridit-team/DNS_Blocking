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

#: Ceiling for one tracked file. Today's largest is
#: ``services/recommended/aggressive.txt`` at 26.9 MiB, and the regressions this
#: guards against were 41.8-97.7 MiB ``services/categories/phishing.txt`` blobs.
MAX_FILE_BYTES = 40 * 1024 * 1024

#: Ceiling for everything outside the generated roots (authored source, docs,
#: workflows, tests). 0.47 MiB today; the budget stops a stray report dump from
#: becoming tracked source.
MAX_AUTHORED_BYTES = 2 * 1024 * 1024

#: Roots the pipeline writes. Everything else counts as authored content.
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
