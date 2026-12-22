"""A retained feed's domains must stay in the category aggregate. Refs #171.

The 2026-12-22 01:50Z publish run failed end-to-end because phishing_army's
optional failure kept its per-source file (last-known-good) while
``services/categories/phishing.txt`` was rebuilt without it: the aggregate lost
95.96% of its domains and the drift gate stopped the whole run. The README's
"Individual Sources" table would have dropped the feed the same way, on a run
that otherwise passed.

These cases drive ``generate_profile_outputs`` against a synthetic profile
(``get_output_profile`` is monkeypatched, so nothing touches the published
tree): one healthy phishing feed, one optional feed whose fetch failed this run
(in ``PRUNE_PROTECTED_SERVICES``, file kept on disk). Every assertion is made
against the bytes the aggregate and the README actually publish.
"""

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

OLD_STAMP = "2026-12-01 00:00:00 UTC"
NEW_STAMP = "2026-12-09 00:00:00 UTC"


def make_profile(root: Path, fmt: str = "hosts") -> dict:
    """A minimal output profile shaped like the generator's real ones."""
    extension = ".txt" if fmt == "hosts" else ".rpz"
    return {
        "format": fmt,
        "file_extension": extension,
        "lists_dir": root / "lists",
        "categories_dir": root / "categories",
        "recommended_dir": root / "recommended",
        "readme_path": root / "README.md",
        "base_dir": root,
        "quality_report_path": root / "quality_report.json",
        "title": "Synthetic",
        "audience": "test",
        "risk": "test",
        "summary": "synthetic profile",
        "quick_start_title": "Quick Start",
        "quick_start_body": "synthetic",
        "category_intro": "synthetic",
        "advanced_intro": "synthetic",
        "usage": [],
        "format_notes": [],
        "recommended_bundles": [],
    }


def publish(profile: dict, path: Path, domains, stamp: str) -> None:
    header = f"# Generated: {stamp}\n# Entries: {len(domains)}"
    generator.write_output_file(profile, path, set(domains), header, preserve_subdomains=False)


def make_service(service_id: str, group: str, domains) -> dict:
    return {
        "group": group,
        "name": generator.humanize_service_name(service_id),
        "domains": set(domains),
        "source_urls": {f"https://example.test/{service_id}"},
    }


@pytest.fixture
def published_tree(tmp_path):
    """A prior run published two phishing feeds; only one answers this run."""
    profile = make_profile(tmp_path)
    healthy = profile["lists_dir"] / "phishing" / "openphish.txt"
    retained = profile["lists_dir"] / "phishing" / "phishing_army.txt"
    publish(profile, healthy, ["openphish.example"], OLD_STAMP)
    publish(profile, retained, ["retained1.example", "retained2.example"], OLD_STAMP)
    return profile, healthy, retained


def run_outputs(profile, services_by_target, monkeypatch, protected):
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", set(protected))
    monkeypatch.setattr(
        generator, "get_output_profile", lambda _name, _profile=profile: _profile
    )
    return generator.generate_profile_outputs(
        "services", services_by_target, NEW_STAMP, policies=None
    )


def read_domains(path: Path) -> set:
    domains = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            domains.add(stripped.split()[1])
    return domains


def read_rpz_domains(path: Path) -> set:
    return {
        line.split()[0].lstrip("*.").rstrip(".")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.endswith(" CNAME .") and not line.startswith(("@ ", "$"))
    }


def test_the_category_keeps_the_retained_feed_domains(published_tree, monkeypatch):
    profile, healthy, retained = published_tree
    services = {"openphish": make_service("openphish", "phishing", ["fresh.example"])}
    run_outputs(profile, services, monkeypatch, protected=["phishing_army"])

    category = profile["categories_dir"] / "phishing.txt"
    served = read_domains(category)
    # The aggregate must be the union of what the per-source files serve: the
    # healthy feed's fresh domains AND the retained feed's last-known-good ones.
    assert served == {"fresh.example", "retained1.example", "retained2.example"}


def test_the_readme_keeps_a_row_for_the_retained_feed(published_tree, monkeypatch):
    profile, healthy, retained = published_tree
    services = {"openphish": make_service("openphish", "phishing", ["fresh.example"])}
    run_outputs(profile, services, monkeypatch, protected=["phishing_army"])

    readme = profile["readme_path"].read_text(encoding="utf-8")
    assert "Phishing Army" in readme, "a retained feed must stay visible in the README"


def test_a_feed_that_never_published_adds_nothing(published_tree, monkeypatch):
    profile, healthy, retained = published_tree
    services = {"openphish": make_service("openphish", "phishing", ["fresh.example"])}
    run_outputs(profile, services, monkeypatch, protected=["never_published_feed"])

    category = profile["categories_dir"] / "phishing.txt"
    assert read_domains(category) == {"fresh.example"}


def test_the_rpz_aggregate_keeps_retained_records(tmp_path, monkeypatch):
    profile = make_profile(tmp_path, fmt="rpz")
    retained = profile["lists_dir"] / "phishing" / "phishing_army.rpz"
    header = "; Generated: " + OLD_STAMP
    generator.write_rpz_file(
        retained, {"retained.example"}, header, preserve_subdomains=False
    )
    services = {"openphish": make_service("openphish", "phishing", ["fresh.example"])}
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", {"phishing_army"})
    monkeypatch.setattr(
        generator, "get_output_profile", lambda _name, _profile=profile: _profile
    )

    generator.generate_profile_outputs("rpz", services, NEW_STAMP, policies=None)

    category = profile["categories_dir"] / "phishing.rpz"
    assert read_rpz_domains(category) == {"fresh.example", "retained.example"}


def test_a_retained_exact_hostname_file_preserves_the_category_flag(tmp_path, monkeypatch):
    profile = make_profile(tmp_path)
    retained = profile["lists_dir"] / "phishing" / "phishing_army.txt"
    retained.parent.mkdir(parents=True, exist_ok=True)
    retained.write_text(
        "# Generated: " + OLD_STAMP + "\n"
        "# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved\n"
        "0.0.0.0 host.retained.example\n",
        encoding="utf-8",
    )
    services = {"openphish": make_service("openphish", "phishing", ["fresh.example"])}
    run_outputs(profile, services, monkeypatch, protected=["phishing_army"])

    category = profile["categories_dir"] / "phishing.txt"
    text = category.read_text(encoding="utf-8")
    assert "exact hostnames preserved" in text, (
        "a retained exact-hostname file must not be collapsed by the category"
    )
