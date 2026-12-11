"""A feed that is allowed to be missing must not read as required, and a gate
page served with HTTP 200 must not silently delete a published feed.

Both defects live in the gap between "the fetch layer recorded a failure" and
"the failure carries the service id that decides whether the run may continue".
``source_policies.json`` marks five feeds ``required: false`` — openphish,
phishing_army, phishtank, threatfox, urlhaus — and ``is_source_required(None)``
is deliberately true, because an untagged failure cannot be proven survivable.
So an untagged failure for an optional feed turns a one-feed outage into a
refused publish, and a payload that parses to nothing turns into a feed that is
neither reported nor retained: it is pruned and nobody is told.
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

POLICIES = json.loads((REPO_ROOT / "scripts" / "source_policies.json").read_text(encoding="utf-8"))

#: A gate page, not a CSV: 200 OK, right content-type family, zero domains.
GATE_PAGE = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>checking</body></html>"


def urlhaus_services():
    return {"urlhaus": generator.make_service_record()}


def test_gate_page_is_stored_so_the_floor_can_judge_it():
    services = urlhaus_services()

    stored = generator.ingest_urlhaus(GATE_PAGE, services)

    assert stored == 0
    assert services["urlhaus"]["group"] == "malware"
    assert services["urlhaus"]["name"] == "URLhaus"
    assert services["urlhaus"]["domains"] == set()


def test_gate_page_becomes_a_recorded_optional_failure(monkeypatch):
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    services = urlhaus_services()
    generator.ingest_urlhaus(GATE_PAGE, services)

    dropped = generator.enforce_min_entries(services, POLICIES)
    assert dropped == ["urlhaus"]
    assert services == {}, "a source below its floor must not be published"

    failures = [entry for entry in generator.SOURCE_FAILURES if entry.get("service") == "urlhaus"]
    assert failures, "the source has to be reported, not just dropped"
    assert "below min_entries" in failures[0]["reason"]

    optional = generator.assert_no_source_failures(policies=POLICIES)
    assert [entry["service"] for entry in optional] == ["urlhaus"]


def test_gate_page_keeps_the_previously_published_file(monkeypatch, tmp_path):
    lists_dir = tmp_path / "lists"
    published = lists_dir / "malware" / "urlhaus.txt"
    published.parent.mkdir(parents=True)
    published.write_text("# Generated: 2026-12-10 02:00:00 UTC\n0.0.0.0 old.example\n", encoding="utf-8")
    orphan = lists_dir / "malware" / "retired_source.txt"
    orphan.write_text("0.0.0.0 gone.example\n", encoding="utf-8")

    profile = {
        "lists_dir": lists_dir,
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": ".txt",
    }
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", set())
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)

    services = urlhaus_services()
    generator.ingest_urlhaus(GATE_PAGE, services)
    generator.enforce_min_entries(services, POLICIES)
    optional = generator.assert_no_source_failures(policies=POLICIES)
    # What main() does with the optional failures: exempt their last good output
    # from the prune. (#81 moves this into protect_retained_outputs.)
    protected = {entry["service"] for entry in optional if entry.get("service")}
    generator.PRUNE_PROTECTED_SERVICES.update(protected)
    removed = generator.prune_stale_outputs("services", set())

    assert "urlhaus" in protected
    assert published.exists(), "the feed subscribers point at must survive the outage"
    assert [path.name for path in removed] == ["retired_source.txt"]


def test_attribute_source_failure_creates_the_record_the_floor_cannot_make():
    generator.SOURCE_FAILURES.clear()

    generator.attribute_source_failure(generator.PHISHTANK_GZ_URL, "phishtank")

    assert generator.SOURCE_FAILURES == [
        {"url": generator.PHISHTANK_GZ_URL, "reason": "unavailable", "service": "phishtank"}
    ]
    assert generator.is_source_required("phishtank", POLICIES) is False


def test_untagged_fallback_failure_reads_as_required_until_it_is_attributed():
    # The defect this pins: phishtank is optional, but a failure recorded by the
    # curl fallback carried no service id, so the run refused to publish for a
    # feed that is allowed to be missing.
    generator.SOURCE_FAILURES.clear()
    generator.SOURCE_FAILURES.append({"url": generator.PHISHTANK_GZ_URL, "reason": "curl 410", "service": None})

    required, optional = generator.split_source_failures(policies=POLICIES)
    assert [entry["url"] for entry in required] == [generator.PHISHTANK_GZ_URL]
    assert optional == []

    generator.attribute_source_failure(generator.PHISHTANK_GZ_URL, "phishtank")

    required, optional = generator.split_source_failures(policies=POLICIES)
    assert required == []
    assert [entry["service"] for entry in optional] == ["phishtank"]
    assert generator.SOURCE_FAILURES[0]["reason"] == "curl 410", "the original reason must survive"


def test_phishtank_outage_is_attributed_across_both_of_its_urls():
    # The call site, not just the helper: both URLs are the same optional feed.
    generator.SOURCE_FAILURES.clear()
    generator.SOURCE_FAILURES.append(
        {"url": generator.PHISHTANK_GZ_URL, "reason": "curl 410", "service": None}
    )

    generator.record_phishtank_outage()

    required, optional = generator.split_source_failures(policies=POLICIES)
    assert required == [], "an optional feed's outage must not refuse the publish"
    assert {entry["url"] for entry in optional} == {generator.PHISHTANK_URL, generator.PHISHTANK_GZ_URL}
    assert {entry["service"] for entry in optional} == {"phishtank"}


def test_every_optional_feed_has_an_entry_floor():
    # A feed allowed to fail needs a floor, or an empty payload would be written
    # as a valid but useless list instead of being retained.
    optional_feeds = {
        service: policy
        for service, policy in POLICIES["services"].items()
        if policy.get("required") is False
    }
    assert optional_feeds, "the policy file must mark the survivable feeds"
    without_floor = sorted(
        service for service, policy in optional_feeds.items() if not policy.get("min_entries")
    )
    assert without_floor == []
