"""The feed-status page has to stay true to the artifacts it describes.

`FEED_STATUS.md` is the page an operator reads to decide whether a list they
subscribe to is current, carried over, quarantined or dead. Prose like that rots
silently: a feed gets repaired, a path moves, a tracker item closes, and the page
keeps telling people the opposite.

So every claim that can be checked against the tree is checked here — the
exception table must match the committed `unavailable_sources` reports, the
paths it names must exist, the profile list must match `repo-index.json`, and the
gate names it uses must still exist in `source_policies.json`.
"""

from pathlib import Path
import json
import re
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

DOC_PATH = REPO_ROOT / "FEED_STATUS.md"
DOC = DOC_PATH.read_text(encoding="utf-8")
LAYERS = ("services", "security", "rpz")
STATES = ("fresh", "retained", "quarantined", "retired")


def exception_rows() -> dict:
    """Map the first cell of each row in the "Current exceptions" table."""
    rows = {}
    for line in DOC.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        rows[cells[0].strip("* ").lower()] = cells
    return rows


def test_the_page_exists_and_names_all_four_states():
    assert DOC_PATH.is_file()
    for state in STATES:
        assert f"**{state}**" in DOC, f"state '{state}' is not documented"


def test_every_unavailable_source_is_documented():
    """A feed the build reports as unreadable must have a row on the page."""
    rows = exception_rows()
    documented = " ".join(" ".join(cells) for cells in rows.values())

    seen = set()
    for layer in LAYERS:
        report = json.loads((REPO_ROOT / layer / "quality_report.json").read_text(encoding="utf-8"))
        for entry in report.get("unavailable_sources") or []:
            service = entry["service"]
            seen.add(service)
            assert service in documented, f"{service} is reported unavailable but not documented"
            assert entry["url"] in DOC, f"{service}: upstream URL {entry['url']} is not named"

    assert seen, "no unavailable sources to document — the page's exception table is now stale"


def test_documented_exceptions_name_their_published_paths_and_owner():
    rows = exception_rows()
    for service in ("threatfox", "urlhaus"):
        assert service in rows, f"{service} has no exception row"
        row = " ".join(rows[service])
        assert row.count(".txt") >= 2, f"{service}: the hosts paths are missing from its row"
        assert ".rpz" in row, f"{service}: the RPZ path is missing from its row"
        assert "tracked in" in row, f"{service}: the row does not name a tracker"


def test_documented_exception_paths_exist():
    """Every published path quoted in the exception rows must exist on disk."""
    rows = exception_rows()
    quoted = set()
    for cells in rows.values():
        for cell in cells:
            quoted.update(re.findall(r"`([a-z0-9_/.]+\.(?:txt|rpz))`", cell))
    assert quoted, "the exception table quotes no paths"
    for relative in quoted:
        assert (REPO_ROOT / relative).is_file(), f"{relative} is documented but not published"


def test_the_profile_table_matches_the_published_index():
    index = json.loads((REPO_ROOT / "repo-index.json").read_text(encoding="utf-8"))
    published = {profile["path"] for profile in index["recommended_profiles"]}
    documented = set(re.findall(r"`([a-z0-9_/]+\.(?:txt|rpz))`", DOC))
    missing = published - documented
    assert not missing, f"the page omits published profiles: {sorted(missing)}"


def test_the_gate_names_are_the_real_policy_keys():
    """Prose that names a gate must name the key the code actually reads."""
    defaults = json.loads(
        (REPO_ROOT / "scripts" / "source_policies.json").read_text(encoding="utf-8")
    )["defaults"]
    for key in ("min_entries", "max_delta_pct"):
        assert key in defaults, f"{key} is no longer a policy default"
        assert key in DOC, f"{key} is a documented gate but not mentioned"


def test_the_page_documents_pinning_and_reverting():
    assert "raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main" in DOC
    assert "<commit-sha>" in DOC, "pinning to a build is not shown"
    assert "sha256sum" in DOC, "the page does not say how to verify what was installed"
    assert "revert" in DOC.lower()


def test_relative_links_resolve():
    """A page that links a file the tree does not have is the defect it warns about."""
    for target in re.findall(r"\]\(([^)]+)\)", DOC):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        assert (REPO_ROOT / target.split("#")[0]).exists(), f"broken link: {target}"
