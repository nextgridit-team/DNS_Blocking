"""Unit coverage for the union promise an advertised aggregate makes.

``services/recommended/home_safe.txt`` is the URL the guide and the README tell a
subscriber to fetch, so its contents are the product. Nothing checked that the
aggregate agreed with the categories it claims to cover: per-file validation
covers service and category files, the drift gate compares each of those against
its own previous version, and an aggregate could drop a category's names or carry
names no category publishes while every other check stayed green.

These fixtures are synthetic: a temporary profile, hand-written category files and
hand-written aggregate files, so each defect can be injected one at a time.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402
import validate_lists  # noqa: E402


def make_profile(tmp_path: Path, *, extension=".txt", fmt="hosts", bundles=None) -> dict:
    return {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "include_groups": None,
        "file_extension": extension,
        "format": fmt,
        "force_exact_groups": set(),
        "force_exact_services": set(),
        "quality_report_path": tmp_path / "quality_report.json",
        "recommended_bundles": bundles
        if bundles is not None
        else [
            {
                "bundle_id": "home_safe",
                "name": "Home Safe",
                "groups": ["abuse", "tracking"],
            }
        ],
    }


def write_hosts(path: Path, names) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"0.0.0.0 {name}\n" for name in names),
        encoding="utf-8",
    )
    return path


def write_rpz(path: Path, names) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"{name}.rpz CNAME .\n" for name in names),
        encoding="utf-8",
    )
    return path


def write_categories(tmp_path: Path, categories, writer=write_hosts, extension=".txt"):
    for group, names in categories.items():
        writer(tmp_path / "categories" / f"{group}{extension}", names)


def composition_issues(profile, profile_name="services"):
    _, issues = validate_lists.check_bundle_composition(profile_name, profile)
    return issues


def messages(issues):
    return [issue["message"] for issue in issues]


def test_an_aggregate_that_equals_its_union_is_accepted(tmp_path):
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example", "b.example"}, "tracking": {"t.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example", "b.example", "t.example"})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert issues == []
    assert summaries[0]["matches_union"] is True
    assert summaries[0]["domain_count"] == 3
    assert summaries[0]["category_counts"] == {"abuse": 2, "tracking": 1}


def test_a_name_a_category_published_but_the_aggregate_dropped_is_reported(tmp_path):
    """The exact failure a subscriber sees as 'adult blocking stopped working'."""
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example", "b.example"}, "tracking": {"t.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example", "t.example"})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert messages(issues) == [
        "aggregate 'home_safe' dropped 1 name(s) published under category 'abuse'"
    ]
    assert issues[0]["group"] == "abuse"
    assert str(issues[0]["path"]).endswith("recommended/home_safe.txt")
    assert summaries[0]["matches_union"] is False


def test_a_name_no_claimed_category_publishes_is_reported(tmp_path):
    """An aggregate may not invent coverage it does not claim."""
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example"}, "tracking": {"t.example"}})
    write_hosts(
        tmp_path / "recommended" / "home_safe.txt",
        {"a.example", "t.example", "stray.example"},
    )

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert messages(issues) == [
        "aggregate 'home_safe' carries 1 name(s) no claimed category publishes"
    ]
    assert summaries[0]["matches_union"] is False


def test_a_mismatch_is_reported_in_both_directions_at_once(tmp_path):
    """One dropped name and one invented name is two defects, not a balance."""
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example", "b.example"}, "tracking": {"t.example"}})
    write_hosts(
        tmp_path / "recommended" / "home_safe.txt",
        {"a.example", "t.example", "stray.example"},
    )

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert messages(issues) == [
        "aggregate 'home_safe' dropped 1 name(s) published under category 'abuse'",
        "aggregate 'home_safe' carries 1 name(s) no claimed category publishes",
    ]
    assert summaries[0]["domain_count"] == summaries[0]["union_count"] == 3
    assert summaries[0]["matches_union"] is False


def test_a_claimed_category_with_no_file_is_reported(tmp_path):
    """The aggregate names a category; the union cannot be computed without it."""
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example"})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert messages(issues) == [
        "aggregate 'home_safe' claims category 'tracking' but tracking.txt is missing"
    ]
    assert summaries[0]["category_counts"] == {"abuse": 1, "tracking": None}
    assert summaries[0]["matches_union"] is False


def test_an_unpublished_aggregate_is_not_checked(tmp_path):
    """Nothing is advertised under a name that was never published."""
    profile = make_profile(tmp_path)
    write_categories(tmp_path, {"abuse": {"a.example"}, "tracking": {"t.example"}})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert summaries == []
    assert issues == []


def test_a_name_shared_by_two_categories_is_counted_once(tmp_path):
    """The promise is set membership, not a line count."""
    profile = make_profile(tmp_path)
    write_categories(
        tmp_path, {"abuse": {"shared.example", "a.example"}, "tracking": {"shared.example"}}
    )
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"shared.example", "a.example"})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert issues == []
    assert summaries[0]["union_count"] == 2


def test_each_bundle_is_judged_on_its_own_categories(tmp_path):
    """A thin ``home_safe`` does not condemn ``family``; a wrong one still fails."""
    profile = make_profile(
        tmp_path,
        bundles=[
            {"bundle_id": "home_safe", "groups": ["abuse"]},
            {"bundle_id": "family", "groups": ["abuse", "adult"]},
        ],
    )
    write_categories(tmp_path, {"abuse": {"a.example"}, "adult": {"x.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example"})
    write_hosts(tmp_path / "recommended" / "family.txt", {"a.example"})

    summaries, issues = validate_lists.check_bundle_composition("services", profile)

    assert messages(issues) == [
        "aggregate 'family' dropped 1 name(s) published under category 'adult'"
    ]
    assert {item["bundle"]: item["matches_union"] for item in summaries} == {
        "home_safe": True,
        "family": False,
    }


def test_an_rpz_aggregate_is_held_to_the_same_promise(tmp_path):
    """The RPZ profile advertises a zone, not a hosts file, with the same shape."""
    profile = make_profile(
        tmp_path,
        extension=".rpz",
        fmt="rpz",
        bundles=[{"bundle_id": "security", "groups": ["phishing", "malware"]}],
    )
    write_categories(
        tmp_path,
        {"phishing": {"p.example"}, "malware": {"m.example"}},
        writer=write_rpz,
        extension=".rpz",
    )
    write_rpz(tmp_path / "recommended" / "security.rpz", {"p.example"})

    summaries, issues = validate_lists.check_bundle_composition("rpz", profile)

    assert messages(issues) == [
        "aggregate 'security' dropped 1 name(s) published under category 'malware'"
    ]
    assert summaries[0]["union_count"] == 2


def test_validate_profile_fails_the_run_and_records_the_aggregate(tmp_path, monkeypatch):
    """A mismatch has to reach the report, not just the CLI."""
    profile = make_profile(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)
    write_categories(tmp_path, {"abuse": {"a.example", "b.example"}, "tracking": {"t.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example"})
    policies = {"defaults": {}, "categories": {}, "services": {}}

    report, issues = validate_lists.validate_profile("services", policies)

    aggregate_issues = [
        issue for issue in issues if str(issue["path"]).endswith("recommended/home_safe.txt")
    ]
    assert len(aggregate_issues) == 2
    assert report["status"] == "failed"
    assert report["summary"]["aggregates_checked"] == 1
    assert report["aggregates"][0]["matches_union"] is False
    assert report["aggregates"][0]["bundle"] == "home_safe"


def test_a_matching_tree_keeps_the_run_green(tmp_path, monkeypatch):
    profile = make_profile(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)
    write_categories(tmp_path, {"abuse": {"a.example"}, "tracking": {"t.example"}})
    write_hosts(tmp_path / "recommended" / "home_safe.txt", {"a.example", "t.example"})
    policies = {"defaults": {}, "categories": {}, "services": {}}

    report, issues = validate_lists.validate_profile("services", policies)

    assert [
        issue for issue in issues if str(issue["path"]).endswith("recommended/home_safe.txt")
    ] == []
    assert report["summary"]["aggregates_checked"] == 1
