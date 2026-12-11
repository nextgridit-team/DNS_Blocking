"""Offline fixtures for the coverage promise an aggregated bundle makes.

``services/recommended/home_safe.txt`` and its siblings are the URLs the README
tells a subscriber to fetch, so a bundle is a promise: "this file blocks these
categories". The generator builds each bundle as a union of category sets, and
until now a category that shipped last run and produced no domains this run was
silently left out of that union — the file still published, its ``Included
categories`` header was just shorter, and nothing in the run, the quality report
or the README recorded that a whole category had gone missing.

Everything here is synthetic: a temporary profile, hand-built category sets, a
pre-existing category file standing in for what the last run published, and a
pre-existing bundle standing in for the last good aggregate.
"""

from collections import defaultdict
from pathlib import Path
import json
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402


STAMP = "2026-12-11 18:00:00 UTC"


def bundle(*, bundle_id="home_safe", groups=("abuse", "tracking"), **extra):
    payload = {
        "bundle_id": bundle_id,
        "name": bundle_id.replace("_", " ").title(),
        "best_for": "synthetic",
        "description": "synthetic fixture",
        "groups": list(groups),
        "preserve_subdomains": False,
    }
    payload.update(extra)
    return payload


def profile(tmp_path: Path, *, bundles, extension=".txt", fmt="hosts"):
    return {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": extension,
        "format": fmt,
        "include_groups": None,
        "force_exact_groups": set(),
        "recommended_bundles": bundles,
    }


def publish_previous_category(tmp_path: Path, group: str, extension=".txt"):
    """Stand in for the category file the last successful run published."""
    path = tmp_path / "categories" / f"{group}{extension}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# {group}\n0.0.0.0 previous-{group}.example\n", encoding="utf-8")
    return path


def published_bundle(tmp_path: Path, name="home_safe.txt", body=None):
    path = tmp_path / "recommended" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        body or f"# Home Safe\n# Generated: 2026-12-01 00:00:00 UTC\n0.0.0.0 old.example\n",
        encoding="utf-8",
    )
    return path


def write_bundle(
    monkeypatch, tmp_path: Path, *, categories, bundles, extension=".txt", fmt="hosts"
):
    """Run one profile's bundle step over hand-built category sets."""
    configuration = profile(tmp_path, bundles=bundles, extension=extension, fmt=fmt)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: configuration)
    domains = defaultdict(set)
    for group, values in categories.items():
        domains[group] = set(values)
    preserve = {group: False for group in categories}
    failures: list = []
    stats = generator.generate_recommended_bundles(
        "services",
        STAMP,
        domains,
        preserve,
        write_failures=failures,
    )
    return configuration, stats, failures


def test_a_complete_bundle_is_written_and_names_every_category(tmp_path, monkeypatch):
    publish_previous_category(tmp_path, "abuse")
    publish_previous_category(tmp_path, "tracking")

    configuration, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"abuse": {"a.example"}, "tracking": {"t.example"}},
        bundles=[bundle()],
    )

    target = configuration["recommended_dir"] / "home_safe.txt"
    assert failures == []
    assert target.exists()
    text = target.read_text(encoding="utf-8")
    assert "Included categories: abuse, tracking" in text
    assert stats[0]["domains"] == 2


def test_a_published_category_that_produced_nothing_blocks_the_publish(
    tmp_path, monkeypatch
):
    """The bug this file exists for: a thinner aggregate used to ship silently."""
    publish_previous_category(tmp_path, "abuse")
    publish_previous_category(tmp_path, "tracking")
    previous = published_bundle(tmp_path)
    before = previous.read_bytes()

    services = {
        "abuse_feed": {"group": "abuse", "name": "Abuse", "domains": {"a.example"}},
        # ``tracking`` shipped last run and has no surviving source this run:
        # every service in the group is unavailable, so its set never enters
        # the union.
    }
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)
    monkeypatch.setattr(
        generator, "get_output_profile", lambda name: profile(tmp_path, bundles=[bundle()])
    )

    with pytest.raises(RuntimeError) as exc:
        generator.generate_profile_outputs("services", services, STAMP)

    message = str(exc.value)
    assert "refusing to prune" in message
    assert "home_safe.txt" in message
    assert "tracking" in message
    # The last good aggregate is still the one a subscriber would fetch.
    assert previous.read_bytes() == before


def test_a_present_but_empty_category_counts_as_missing(tmp_path, monkeypatch):
    """A group key with no domains is as absent as a missing key."""
    publish_previous_category(tmp_path, "abuse")
    publish_previous_category(tmp_path, "tracking")

    _, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"abuse": {"a.example"}, "tracking": set()},
        bundles=[bundle()],
    )

    assert stats == []
    assert len(failures) == 1
    assert "tracking" in failures[0]
    assert not (tmp_path / "recommended" / "home_safe.txt").exists()


def test_a_bundle_with_no_rebuildable_category_is_not_dropped_silently(
    tmp_path, monkeypatch
):
    """Every category missing used to take the ``continue`` branch, silently."""
    publish_previous_category(tmp_path, "abuse")
    publish_previous_category(tmp_path, "tracking")

    _, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"unrelated": {"u.example"}},
        bundles=[bundle()],
    )

    assert stats == []
    assert len(failures) == 1
    assert "abuse" in failures[0] and "tracking" in failures[0]


def test_a_category_that_never_published_is_not_a_regression(tmp_path, monkeypatch):
    """No invented history: a group with no published file has nothing to lose."""
    publish_previous_category(tmp_path, "abuse")

    _, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"abuse": {"a.example"}},
        bundles=[bundle()],
    )

    assert failures == []
    assert stats and stats[0]["domains"] == 1


def test_only_the_incomplete_bundle_is_held_back(tmp_path, monkeypatch):
    """One bad bundle must not corrupt its sibling, and must not be invented."""
    for group in ("abuse", "tracking", "adult", "gambling"):
        publish_previous_category(tmp_path, group)

    _, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={
            "abuse": {"a.example"},
            "tracking": {"t.example"},
            "adult": {"x.example"},
        },
        bundles=[
            bundle(bundle_id="home_safe", groups=("abuse", "tracking")),
            bundle(
                bundle_id="family", groups=("abuse", "tracking", "adult", "gambling")
            ),
        ],
    )

    written = sorted(item["bundle_id"] for item in stats)
    assert written == ["home_safe"]
    assert len(failures) == 1
    assert "family" in failures[0]
    assert "gambling" in failures[0]
    assert not (tmp_path / "recommended" / "family.txt").exists()


def test_an_rpz_bundle_is_held_to_the_same_rule(tmp_path, monkeypatch):
    """The RPZ profile publishes the same kind of aggregate."""
    publish_previous_category(tmp_path, "phishing", extension=".rpz")
    publish_previous_category(tmp_path, "malware", extension=".rpz")

    _, stats, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"phishing": {"p.example"}},
        bundles=[bundle(bundle_id="security", groups=("phishing", "malware"))],
        extension=".rpz",
        fmt="rpz",
    )

    assert stats == []
    assert len(failures) == 1
    assert "security.rpz" in failures[0]
    assert "malware" in failures[0]


def test_the_failure_is_readable_json_for_an_operator(tmp_path, monkeypatch):
    """The recorded failure has to survive into a report a human reads."""
    publish_previous_category(tmp_path, "abuse")
    publish_previous_category(tmp_path, "tracking")

    _, _, failures = write_bundle(
        monkeypatch,
        tmp_path,
        categories={"abuse": {"a.example"}},
        bundles=[bundle()],
    )
    rendered = json.loads(json.dumps({"failures": failures}))

    assert rendered["failures"] == failures
    assert failures[0].endswith(
        "categories published last run produced no domains: tracking"
    )
