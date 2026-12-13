"""A published feed must name the upstream its bytes actually came from.

`feed_inventory.json` documents a `source_urls` column: the locator(s) for the
feed's source, so an operator holding a stale file can check the upstream by
hand. Until this change the column was empty for every one of the 1,440
published rows — the documented mechanism ("the generator records the URL it
fetched each service from") did not exist, and the doc read as if it did.

The provenance now travels with the bytes: the generator writes one
`Source:` header line per upstream it successfully fetched a service's domains
from, and the inventory reads those lines back off the file it is hashing. That
keeps a single source of truth — the file the subscriber downloads — so a row
cannot claim an upstream the file does not name, and a file cannot name an
upstream the inventory silently drops.

Two limits are deliberate and asserted below:

* an aggregate (category or recommended bundle) is derived from other feeds and
  has no upstream of its own, so it must stay empty rather than borrow one;
* a URL that authenticates is scrubbed before it is published. A header is
  world-readable and a key in it is a leaked key.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import feed_inventory  # noqa: E402
import generator  # noqa: E402

INVENTORY = REPO_ROOT / "feed_inventory.json"


def make_services():
    return defaultdict(generator.make_service_record)


def test_scrub_source_url_removes_userinfo_and_credentials():
    scrubbed = generator.scrub_source_url(
        "https://user:hunter2@example.org/feed.txt?auth_key=abc123&format=txt"
    )

    assert "hunter2" not in scrubbed
    assert "abc123" not in scrubbed
    assert scrubbed.startswith("https://example.org/feed.txt?")
    assert "auth_key=REDACTED" in scrubbed
    # A harmless parameter survives: stripping the whole query would leave the
    # reader unable to reproduce the fetch.
    assert "format=txt" in scrubbed


def test_scrub_source_url_leaves_a_plain_url_alone():
    url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    assert generator.scrub_source_url(url) == url


def test_record_source_url_scrubs_and_ignores_unknown_services():
    services = make_services()
    services["demo"]  # a real target: recording never invents a service

    generator.record_source_url(services, "absent", "https://example.org/x.txt")
    assert "absent" not in services

    generator.record_source_url(services, "demo", "https://u:p@example.org/feed?token=t")
    assert services["demo"]["source_urls"] == {"https://example.org/feed?token=REDACTED"}

    # Recording is idempotent: a service fed by two URLs names both.
    generator.record_source_url(services, "demo", "https://mirror.example.org/feed")
    assert len(services["demo"]["source_urls"]) == 2


def test_format_source_lines_is_sorted_one_line_per_upstream():
    text = generator.format_source_lines({"https://b.example/x", "https://a.example/y"}, "#")

    assert text == "# Source: https://a.example/y\n# Source: https://b.example/x\n"
    assert generator.format_source_lines(set(), "#") == ""


def comment_block(text: str) -> str:
    """Return the leading comment block of a feed (the `Format:` line holds dots)."""
    lines = []
    for line in text.splitlines():
        if line.startswith("0.0.0.0"):
            break
        lines.append(line)
    return "\n".join(lines)


def _profile_dirs(tmp_path: Path) -> dict:
    return {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": ".txt",
        "format": "hosts",
        "include_groups": None,
        "force_exact_groups": set(),
        "recommended_bundles": [],
    }


def _write_service(tmp_path: Path, monkeypatch, *, source_urls) -> str:
    profile = _profile_dirs(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)

    services = make_services()
    services["threatfox"] = {
        "group": "malware",
        "name": "ThreatFox",
        "domains": {"fresh.example"},
        "source_urls": set(source_urls),
    }
    generator.generate_profile_outputs("services", services, "2026-12-13 00:00:00 UTC")
    return (profile["lists_dir"] / "malware" / "threatfox.txt").read_text(encoding="utf-8")


def test_the_written_header_names_each_upstream(tmp_path, monkeypatch):
    text = _write_service(
        tmp_path, monkeypatch, source_urls={"https://b.example/x", "https://a.example/y"}
    )
    header = comment_block(text)

    assert "# Source: https://a.example/y\n" in header
    assert "# Source: https://b.example/x\n" in header
    # Provenance sits inside the leading comment block, above the first record.
    assert header.index("# Source:") > header.index("# Format:")
    assert text.count("Source:") == 2


def test_a_fetched_service_that_cannot_name_its_upstream_is_refused(tmp_path, monkeypatch):
    """The publisher must not write a file whose provenance is unrecoverable.

    Before this gate the only thing standing between a dropped
    ``record_source_url`` call and an unattributable feed was nobody noticing:
    the file would publish with no ``Source:`` line and the inventory would
    report the row's URLs as "unknown" forever.
    """
    with pytest.raises(RuntimeError) as excinfo:
        _write_service(tmp_path, monkeypatch, source_urls=set())

    message = str(excinfo.value)
    assert "service records no upstream" in message
    assert "threatfox.txt" in message
    # The failed run must not leave the earlier file behind as if it published.
    assert not (tmp_path / "lists" / "malware" / "threatfox.txt").exists()


def test_a_curated_entry_added_to_a_fed_service_is_marked_fed():
    """A curated id is not a licence to skip attribution when a feed fed it.

    `grindr` is the live case: `custom_domains.json` lists it, and the AdGuard
    registry supplies its domains. `apply_custom_domains` runs after every
    ingest, so a service that already holds domains was fed and its curated
    entry is an addition, not its only source.
    """
    services = make_services()
    services["grindr"]["group"] = "dating"
    services["grindr"]["name"] = "Grindr"
    services["grindr"]["domains"].update({"grindr.com"})

    generator.apply_custom_domains(
        services, {"grindr": {"category": "adult", "name": "Grindr", "domains": ["grindr.com"]}}
    )

    assert services["grindr"]["fed_domains"] is True


def test_a_curated_service_no_feed_touched_is_not_marked_fed():
    services = make_services()

    generator.apply_custom_domains(
        services, {"googleDNS": {"category": "dns", "name": "Google DNS", "domains": ["dns.google.com"]}}
    )

    assert not services["googleDNS"].get("fed_domains")


def test_a_curated_service_a_feed_also_fed_is_refused_without_its_upstream(tmp_path, monkeypatch):
    """The exemption must not survive a feed losing its attribution."""
    profile = _profile_dirs(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)

    services = make_services()
    # The feed populated the record, then the curated entry merged into it...
    services["grindr"]["group"] = "adult"
    services["grindr"]["name"] = "Grindr"
    services["grindr"]["domains"].update({"grindr.com"})
    generator.apply_custom_domains(
        services, {"grindr": {"category": "adult", "name": "Grindr", "domains": ["grindr.com"]}}
    )
    # ...and the ingest never recorded where those domains came from.
    services["grindr"]["source_urls"] = set()
    assert "grindr" in generator.curated_service_ids()

    with pytest.raises(RuntimeError) as excinfo:
        generator.generate_profile_outputs("services", services, "2026-12-13 00:00:00 UTC")

    assert "service records no upstream" in str(excinfo.value)
    assert "grindr.txt" in str(excinfo.value)
    assert not (profile["lists_dir"] / "adult" / "grindr.txt").exists()


def test_a_curated_service_publishes_without_an_upstream(tmp_path, monkeypatch):
    """A service whose domains live in this repo has no URL to name."""
    profile = _profile_dirs(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)

    services = make_services()
    services["googleDNS"] = {
        "group": "dns",
        "name": "Google DNS",
        "domains": {"dns.google.com"},
        "source_urls": set(),
    }
    assert "googleDNS" in generator.curated_service_ids()

    generator.generate_profile_outputs("services", services, "2026-12-13 00:00:00 UTC")
    text = (profile["lists_dir"] / "dns" / "googleDNS.txt").read_text(encoding="utf-8")

    assert "Source:" not in text
    # Absence must not be dressed up as a value an operator could chase.
    assert "unknown" not in comment_block(text)


def test_rpz_header_uses_the_semicolon_comment_prefix(tmp_path, monkeypatch):
    profile = _profile_dirs(tmp_path)
    profile["format"] = "rpz"
    profile["file_extension"] = ".rpz"
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)

    services = make_services()
    services["threatfox"] = {
        "group": "malware",
        "name": "ThreatFox",
        "domains": {"fresh.example"},
        "source_urls": {"https://example.org/feed.txt"},
    }
    generator.generate_profile_outputs("rpz", services, "2026-12-13 00:00:00 UTC")

    text = (profile["lists_dir"] / "malware" / "threatfox.rpz").read_text(encoding="utf-8")
    assert "; Source: https://example.org/feed.txt\n" in text
    assert "# Source:" not in text


def test_declared_source_urls_reads_only_the_leading_comment_block(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text(
        "# Demo\n"
        "# Generated: 2026-12-13 00:00:00 UTC\n"
        "# Source: https://b.example/x\n"
        "# Source: https://a.example/y\n"
        "# Source: https://a.example/y\n"
        "# Original domains (before deduplication): 2\n"
        "0.0.0.0 a.example\n"
        "0.0.0.0 source:example.org\n",
        encoding="utf-8",
    )

    assert feed_inventory.declared_source_urls(path) == [
        "https://a.example/y",
        "https://b.example/x",
    ]


def test_declared_source_urls_is_empty_for_a_header_without_provenance(tmp_path):
    path = tmp_path / "category.txt"
    path.write_text(
        "# Malware Blocklist\n# Generated: 2026-12-13 00:00:00 UTC\n0.0.0.0 a.example\n",
        encoding="utf-8",
    )

    assert feed_inventory.declared_source_urls(path) == []


def test_a_retained_rows_urls_are_the_header_plus_the_outage(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text("# Source: https://example.org/feed.txt\n0.0.0.0 a.example\n")

    urls = feed_inventory._source_urls_for(
        path, {"url": "https://mirror.example.org/feed.txt?auth_key=secret"}
    )
    assert urls == ["https://example.org/feed.txt", "https://mirror.example.org/feed.txt"]

    assert feed_inventory._source_urls_for(path, None) == ["https://example.org/feed.txt"]
    assert feed_inventory._source_urls_for(tmp_path / "missing.txt", None) == []


@pytest.fixture(scope="module")
def inventory_rows():
    data = json.loads(INVENTORY.read_text(encoding="utf-8"))
    return data["feeds"]


def test_every_published_service_row_matches_the_source_lines_in_its_file(inventory_rows):
    """The column and the bytes must agree, in both directions.

    Regenerating the inventory without the files, or the files without the
    inventory, breaks this: the row would name an upstream its file does not, or
    the file would name one the row dropped.
    """
    checked = 0
    declared = 0
    for row in inventory_rows:
        if row.get("status") != "published":
            continue
        path = REPO_ROOT / row["path"]
        assert path.exists(), row["path"]
        on_disk = feed_inventory.declared_source_urls(path)
        assert row["source_urls"] == on_disk, f"{row['path']}: {row['source_urls']} != {on_disk}"
        checked += 1
        declared += bool(on_disk)

    assert checked > 1000
    # A build where nothing declares an upstream is the state this test exists to
    # prevent from coming back unnoticed.
    assert declared > 1000


def test_aggregates_declare_no_upstream_of_their_own(inventory_rows):
    aggregates = [row for row in inventory_rows if row.get("kind") in {"category", "recommended"}]

    assert aggregates
    for row in aggregates:
        assert row["source_urls"] == [], f"{row['path']} borrowed an upstream it does not have"
        assert feed_inventory.declared_source_urls(REPO_ROOT / row["path"]) == []
