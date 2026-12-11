"""Provenance: the URL a published service file was fetched from.

The tracker asks for an inventory that links each feed to its source. Until now
the shipped inventory carried a service id and nothing else, and the service id
is a local name - `threatfox` - not a locator. The only place the upstream URL
existed was inside the generator's own call sites, so a subscriber seeing a stale
feed had no way to check the source without reading our code.

These tests pin the three hops that carry the URL from the fetch to the published
row, and the two properties that make the result trustworthy: the first
successful fetch wins, and a URL never reaches the published file unscrubbed.
"""

import ast
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import feed_inventory  # noqa: E402
import generator  # noqa: E402
import validate_lists  # noqa: E402


# ---------------------------------------------------------------- generator


def test_a_recorded_source_is_remembered():
    services = {"threatfox": generator.make_service_record()}

    generator.note_source(services, "threatfox", "https://example.test/tf.csv")

    assert services["threatfox"]["source_url"] == "https://example.test/tf.csv"


def test_the_first_source_wins():
    """A service built from several URLs is attributed to the first one.

    Later supplementary fetches must not rewrite the attribution, or the
    published URL would depend on ingest order rather than on where the file
    actually came from.
    """
    services = {"svc": generator.make_service_record()}

    generator.note_source(services, "svc", "https://first.test/list.txt")
    generator.note_source(services, "svc", "https://second.test/extra.txt")

    assert services["svc"]["source_url"] == "https://first.test/list.txt"


@pytest.mark.parametrize("url", [None, ""])
def test_an_absent_url_records_nothing(url):
    services = {"svc": generator.make_service_record()}

    generator.note_source(services, "svc", url)

    assert services["svc"]["source_url"] is None


def test_an_unknown_service_is_ignored_rather_than_created():
    """Recording must not invent a service record that later code would publish."""
    services = {}

    generator.note_source(services, "ghost", "https://example.test/x.txt")

    assert services == {}


def test_the_sidecar_is_written_only_when_the_run_asks_for_it(tmp_path, monkeypatch):
    services = {
        "kept": {**generator.make_service_record(), "source_url": "https://example.test/a.txt"},
        "unattributed": generator.make_service_record(),
    }
    destination = tmp_path / "sources.json"
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(destination))

    generator.write_service_sources_report(services)

    assert json.loads(destination.read_text()) == {"kept": "https://example.test/a.txt"}


def test_no_sidecar_path_means_no_file(tmp_path, monkeypatch):
    monkeypatch.delenv("DNSB_SERVICE_SOURCES", raising=False)

    generator.write_service_sources_report({"svc": generator.make_service_record()})

    assert not list(tmp_path.iterdir())


def test_an_unwritable_sidecar_does_not_stop_the_publish(tmp_path, monkeypatch, caplog):
    """Provenance is enrichment. Losing it must not lose the feeds."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("in the way")
    destination = blocker / "sources.json"
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(destination))
    services = {"svc": {**generator.make_service_record(), "source_url": "https://e.test/a"}}

    generator.write_service_sources_report(services)

    assert not destination.exists()


def test_the_sidecar_is_written_before_any_output_is_touched():
    """The report must describe the run that publishes, not a later one.

    Structural because the call site sits inside ``main()``, which needs the
    network to run. Same approach the retained-evidence guard uses.
    """
    tree = ast.parse((REPO_ROOT / "scripts" / "generator.py").read_text(encoding="utf-8"))
    main = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "main"
    )
    order = []
    for node in ast.walk(main):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name in {"write_service_sources_report", "assert_no_source_failures"}:
            order.append((node.lineno, name))

    calls = [name for _, name in sorted(order)]
    assert calls.count("write_service_sources_report") == 1, calls
    # assert_no_source_failures is the gate: past it, the tree gets written.
    assert calls.index("write_service_sources_report") < calls.index(
        "assert_no_source_failures"
    ), calls


# ---------------------------------------------------------------- validator


def test_the_validator_reads_the_sidecar(tmp_path, monkeypatch):
    destination = tmp_path / "sources.json"
    destination.write_text(json.dumps({"threatfox": "https://example.test/tf.csv"}))
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(destination))

    assert validate_lists.load_service_sources() == {
        "threatfox": "https://example.test/tf.csv"
    }


@pytest.mark.parametrize(
    "payload",
    ["not json at all", json.dumps(["a", "b"]), json.dumps({"svc": 7}), json.dumps({"svc": ""})],
)
def test_a_bad_sidecar_reads_as_no_provenance(tmp_path, monkeypatch, payload):
    destination = tmp_path / "sources.json"
    destination.write_text(payload)
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(destination))

    assert validate_lists.load_service_sources() == {}


def test_a_missing_sidecar_reads_as_no_provenance(tmp_path, monkeypatch):
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(tmp_path / "absent.json"))

    assert validate_lists.load_service_sources() == {}


def test_the_report_carries_the_url_for_service_files_only(tmp_path, monkeypatch):
    profile = {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "include_groups": None,
        "file_extension": ".txt",
        "format": "hosts",
        "force_exact_groups": set(),
        "force_exact_services": set(),
        "quality_report_path": tmp_path / "quality_report.json",
    }
    service_file = profile["lists_dir"] / "malware" / "core_list.txt"
    service_file.parent.mkdir(parents=True)
    service_file.write_text("0.0.0.0 one.test\n0.0.0.0 two.test\n", encoding="utf-8")
    category_file = profile["categories_dir"] / "malware.txt"
    category_file.parent.mkdir(parents=True)
    category_file.write_text("0.0.0.0 one.test\n", encoding="utf-8")

    sidecar = tmp_path / "sources.json"
    sidecar.write_text(json.dumps({"core_list": "https://example.test/core.txt"}))
    monkeypatch.setenv("DNSB_SERVICE_SOURCES", str(sidecar))
    monkeypatch.setenv("DNSB_UNAVAILABLE_SOURCES", str(tmp_path / "absent.json"))
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)

    report, _ = validate_lists.validate_profile(
        "services", {"defaults": {}, "categories": {}, "services": {"core_list": {"group": "malware"}}}
    )

    by_path = {item["path"]: item for item in report["files"]}
    service_row = next(item for path, item in by_path.items() if path.endswith("core_list.txt"))
    category_row = next(item for path, item in by_path.items() if path.endswith("malware.txt"))
    assert service_row["source_url"] == "https://example.test/core.txt"
    # A category is assembled from several services, so it has no single source.
    assert "source_url" not in category_row


# ---------------------------------------------------------------- inventory


def test_the_inventory_publishes_the_scrubbed_url(tmp_path):
    """Credentials in a feed URL must not reach a public JSON file."""
    feed = tmp_path / "feeds" / "core_list.txt"
    feed.parent.mkdir(parents=True)
    feed.write_text("# Generated: 2026-12-10 01:00:00 UTC\n0.0.0.0 one.test\n", encoding="utf-8")
    row = {
        "path": "feeds/core_list.txt",
        "profile": "services",
        "kind": "service",
        "group": "malware",
        "service": "core_list",
        "entries": 1,
        "baseline_entries": None,
        "source_url": "https://user:hunter2@example.test/core.txt",
    }

    built = feed_inventory.build_row(
        row,
        root=tmp_path,
        previous=None,
        outage=None,
        run_retrieved_at="2026-12-10 01:05:00 UTC",
        now=feed_inventory.datetime(2026, 12, 10, 2, tzinfo=feed_inventory.timezone.utc),
        max_age_days=1.0,
        required=False,
    )

    assert built["source_urls"] == ["https://example.test/core.txt"]
    assert "hunter2" not in json.dumps(built)


def test_a_retained_feed_keeps_the_outage_url_when_no_source_is_recorded(tmp_path):
    feed = tmp_path / "feeds" / "core_list.txt"
    feed.parent.mkdir(parents=True)
    feed.write_text("# Generated: 2026-12-09 01:00:00 UTC\n0.0.0.0 one.test\n", encoding="utf-8")
    row = {
        "path": "feeds/core_list.txt",
        "profile": "services",
        "kind": "service",
        "group": "malware",
        "service": "core_list",
        "entries": 1,
        "baseline_entries": None,
    }

    built = feed_inventory.build_row(
        row,
        root=tmp_path,
        previous=None,
        outage={"service": "core_list", "url": "https://example.test/core.txt", "reason": "410 Gone"},
        run_retrieved_at="2026-12-10 01:05:00 UTC",
        now=feed_inventory.datetime(2026, 12, 10, 2, tzinfo=feed_inventory.timezone.utc),
        max_age_days=1.0,
        required=False,
    )

    assert built["status"] == feed_inventory.RETAINED
    assert built["source_urls"] == ["https://example.test/core.txt"]


def test_the_same_url_is_not_published_twice(tmp_path):
    feed = tmp_path / "feeds" / "core_list.txt"
    feed.parent.mkdir(parents=True)
    feed.write_text("# Generated: 2026-12-09 01:00:00 UTC\n0.0.0.0 one.test\n", encoding="utf-8")
    row = {
        "path": "feeds/core_list.txt",
        "profile": "services",
        "kind": "service",
        "group": "malware",
        "service": "core_list",
        "entries": 1,
        "baseline_entries": None,
        "source_url": "https://example.test/core.txt",
    }

    built = feed_inventory.build_row(
        row,
        root=tmp_path,
        previous=None,
        outage={"service": "core_list", "url": "https://example.test/core.txt", "reason": "410 Gone"},
        run_retrieved_at="2026-12-10 01:05:00 UTC",
        now=feed_inventory.datetime(2026, 12, 10, 2, tzinfo=feed_inventory.timezone.utc),
        max_age_days=1.0,
        required=False,
    )

    assert built["source_urls"] == ["https://example.test/core.txt"]


def test_report_rows_pass_the_url_through():
    reports = [
        {
            "profile": "services",
            "generated_at": "2026-12-10T01:00:00+00:00",
            "files": [
                {"path": "services/lists/malware/core_list.txt", "service": "core_list",
                 "source_url": "https://example.test/core.txt", "domain_count": 2},
                {"path": "services/lists/malware/other.txt", "service": "other", "domain_count": 1},
            ],
        }
    ]

    rows = feed_inventory.report_rows(reports)

    assert rows[0]["source_url"] == "https://example.test/core.txt"
    assert rows[1]["source_url"] is None


def test_every_literal_service_ingest_records_its_source():
    """A source that forgets provenance is invisible until someone needs it.

    Only literal keys can be checked statically; a service whose id is a variable
    (AdGuard, UKLANS, the curated feed table) is covered by the runtime tests
    above. For the literal ones - the five single-feed services and the two adult
    lists - this pins the rule: if the block ingests, it also reports where from.
    """
    tree = ast.parse((REPO_ROOT / "scripts" / "generator.py").read_text(encoding="utf-8"))
    main = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "main"
    )

    ingested = set()
    recorded = set()
    for node in ast.walk(main):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name in {"update", "add"} and node.args:
            target = node.func.value
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and target.slice.value == "domains"
                and isinstance(target.value, ast.Subscript)
                and isinstance(target.value.slice, ast.Constant)
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id == "services_by_target"
            ):
                ingested.add(target.value.slice.value)
        if name == "note_source" and len(node.args) >= 2:
            key = node.args[1]
            if isinstance(key, ast.Constant):
                recorded.add(key.value)

    assert ingested, "no literal ingest sites found - the AST shape changed"
    assert ingested <= recorded, f"ingests without provenance: {sorted(ingested - recorded)}"
