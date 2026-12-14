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
import pytest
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


STAMP_RE = re.compile(r"Generated: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def published_stamp(relative: str) -> str:
    text = (REPO_ROOT / relative).read_text(encoding="utf-8")
    match = STAMP_RE.search(text)
    assert match, f"{relative} has no Generated: stamp"
    return match.group(1)


def test_the_frozen_dates_quoted_match_the_published_files():
    """A quoted date that drifts from the file is how a status page lies.

    Editing a date in the table used to change nothing: the page kept claiming
    a freeze date the files no longer carried.
    """
    rows = exception_rows()
    for service in ("threatfox", "urlhaus"):
        row = " ".join(rows[service])
        quoted = set(re.findall(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", row))
        assert len(quoted) == 1, f"{service}: the row should quote exactly one date, got {quoted}"
        quoted_date = quoted.pop()
        for relative in re.findall(r"`([a-z0-9_/.]+\.(?:txt|rpz))`", row):
            if service not in relative:
                continue
            assert published_stamp(relative) == quoted_date, (
                f"{relative} carries {published_stamp(relative)}, the page says {quoted_date}"
            )


def test_the_amazon_row_matches_the_hardening_report():
    """The policy-quarantine row must agree with the report that records the skip.

    It must *not* quote the live variant count: that number moves on every
    hardening run (311 when this page was written, 309 the next day), so quoting
    it turns a true page into a false one and a green build into a red one. The
    row argues from the cap, which is code, and the test derives the cap from the
    same place the generator does.
    """
    from generate_twisted import DEFAULT_MAX_VARIANTS_PER_SEED as CAP  # noqa: PLC0415

    row = " ".join(exception_rows()["amazon brand impersonation"])
    report = json.loads((REPO_ROOT / "hardening" / "report.json").read_text(encoding="utf-8"))
    amazon = next(t for t in report["targets"] if t["service_id"] == "amazon")
    assert amazon["had_skipped_seed"] is True
    assert amazon["published"] is False
    variants = max(seed["count"] for seed in amazon["seed_results"] if seed["skipped"])
    assert str(CAP) in row, f"the page does not quote the {CAP}-variant cap"
    assert variants > CAP, f"the seed was skipped at {variants}, which is not over the cap"
    assert f"{variants} variants" not in row, (
        f"the page pins the live variant count ({variants}); it moves every run"
    )
    assert "skipped" in row.lower()
    assert published_stamp(amazon["path"]) in row, "the page does not quote the frozen file's own stamp"


def test_the_page_does_not_claim_the_stamp_equals_generated_at():
    """The two timestamps differ by construction; the page used to say they match."""
    assert "and again under `generated_at`" not in DOC
    assert "validated" in DOC and "generated_at" in DOC


def test_the_page_names_every_quarantine_gate():
    row = " ".join(exception_rows()["amazon brand impersonation"])
    assert "max_variants_per_seed" in row or "max_variants_per_seed" in DOC
    for key in ("min_entries", "max_delta_pct", "max_variants_per_seed"):
        assert key in DOC, f"the gate {key} is not named on the page"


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


def inventory_section() -> str:
    """The `## The machine-readable version` section, sliced by its own heading."""
    start = DOC.index("## The machine-readable version")
    end = DOC.find("\n## ", start + 1)
    return DOC[start:] if end == -1 else DOC[start:end]


def test_the_page_documents_the_inventory_block_it_points_at():
    """Every top-level field a reader meets is named, and the clock is explained.

    The page sent readers to `feed_inventory.json` and described the rows, but not
    the block above them: nothing said that `age_days`, `freshness` and
    `summary.stale` are measured against `generated_at` rather than "now", which is
    the one thing that tells a reader the file itself can be out of date.
    """
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    section = inventory_section()
    missing = sorted(f"`{key}`" for key in committed if f"`{key}`" not in section)
    assert not missing, f"the page does not name the inventory's own fields: {missing}"

    assert "relative to" in section and "measured against this clock" in section, (
        "the page no longer says what the freshness verdicts are measured against"
    )
    assert "Is this file itself current" in section, (
        "the page does not tell a reader how to notice the artifact itself is stale"
    )


def test_the_page_points_at_the_inventory_instead_of_asking_for_arithmetic():
    """The four-state table is a fallback; the file is the answer."""
    assert "feed_inventory.json" in DOC
    assert "raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/feed_inventory.json" in DOC
    # The example must filter on the field the inventory actually carries.
    assert 'if not r["fresh"]' in DOC


def test_every_status_the_inventory_emits_is_named_on_the_page():
    if not (REPO_ROOT / "scripts" / "feed_inventory.py").is_file():
        pytest.skip("feed_inventory.py ships with the per-feed evidence lane (#65)")
    import feed_inventory

    emitted = {feed_inventory.PUBLISHED, feed_inventory.RETAINED, feed_inventory.MISSING, feed_inventory.UNREPORTED}
    documented = set(re.findall(r"\| `(\w+)` \|", DOC))
    assert emitted <= documented, emitted - documented


def test_the_page_states_that_a_refused_build_is_not_a_green_one():
    """An empty or incomplete run must read as 'no update', not 'all fresh'."""
    assert "summary.complete" in DOC
    assert "summary.all_fresh" in DOC
    assert "no feeds at all" in DOC


def test_the_page_scopes_the_inventory_to_the_three_generated_profiles():
    """The inventory covers what the daily publisher generates - and says so."""
    assert "### What the inventory does not cover" in DOC
    section = DOC.split("### What the inventory does not cover", 1)[1].split("\n## ", 1)[0]
    for tree in ("hardening/", "tunneling/"):
        assert f"`{tree}`" in section, f"{tree} is not called out as outside the inventory"
    for readme in ("hardening/README.md", "hardening/active_impersonation/README.md", "tunneling/README.md"):
        assert f"]({readme})" in section, f"the scope table does not send a {readme} subscriber anywhere"
    assert "one row per published feed" not in DOC, "the page claims coverage the inventory does not have"
    for profile in ("`services`", "`security`", "`rpz`"):
        assert profile in DOC, f"the page does not name {profile} as covered"


def test_the_inventory_scope_claim_matches_the_inventory():
    """Pin the scope paragraph to the artifact, when the artifact is present.

    If the inventory ever grows hardening or tunneling rows, the paragraph above
    is the thing that becomes wrong.
    """
    if not (REPO_ROOT / "feed_inventory.json").is_file():
        pytest.skip("feed_inventory.json ships with the per-feed evidence lane (#65)")
    inventory = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    covered = set(inventory["profiles"])
    named = {p for p in ("services", "security", "rpz") if f"`{p}`" in DOC}
    assert covered <= named, f"the page does not name the profiles the inventory covers: {sorted(covered - named)}"
    out_of_scope = [row for row in inventory["feeds"] if row["path"].startswith(("hardening/", "tunneling/"))]
    assert not out_of_scope, "the inventory now carries hardening/tunneling rows; update the scope section"


AGGREGATE_MARKERS = ("/recommended/", "/categories/")


def test_the_page_separates_an_aggregate_row_from_an_unknown_source():
    """Empty `source_urls` means two things, and the page has to say both.

    An aggregate layer (`services/recommended/`, `rpz/categories/`, ...) is built
    from many services and has no single upstream, so an empty column there is the
    design rather than a gap. A service file with an empty column is genuinely
    unknown. One sentence covering both would be wrong for one of them.
    """
    flat = " ".join(DOC.split())
    assert "aggregate layers" in flat, "the page no longer names aggregate layers"
    for layer in ("services/recommended/", "rpz/categories/"):
        assert layer in flat, f"the page does not name {layer} as an aggregate layer"
    assert "by construction" in flat, "the page does not say why an aggregate row is empty"
    assert "unknown" in flat, "the page does not keep 'unknown' for a service row"


def test_no_aggregate_row_claims_a_single_upstream():
    """A URL on an aggregate row would name one of its many sources as *the* source."""
    inventory = REPO_ROOT / "feed_inventory.json"
    if not inventory.exists():
        pytest.skip("feed_inventory.json is not in this tree yet")
    rows = json.loads(inventory.read_text(encoding="utf-8"))["feeds"]
    offenders = [
        row["path"]
        for row in rows
        if any(marker in row["path"] for marker in AGGREGATE_MARKERS) and row.get("source_urls")
    ]
    assert not offenders, "aggregate layers must not name a single upstream: " + ", ".join(offenders[:5])


def test_the_aggregate_markers_describe_real_paths():
    """Guard the marker list itself: if a layer moves, this test says so."""
    inventory = REPO_ROOT / "feed_inventory.json"
    if not inventory.exists():
        pytest.skip("feed_inventory.json is not in this tree yet")
    rows = json.loads(inventory.read_text(encoding="utf-8"))["feeds"]
    matched = [row["path"] for row in rows if any(marker in row["path"] for marker in AGGREGATE_MARKERS)]
    assert matched, "no row matches the aggregate markers; the layer layout changed"
    assert any(path.endswith(".rpz") for path in matched), "RPZ aggregates are missing from the match"
    assert any(path.endswith(".txt") for path in matched), "hosts aggregates are missing from the match"
