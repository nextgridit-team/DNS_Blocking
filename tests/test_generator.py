from collections import defaultdict
from pathlib import Path
import logging
import sys
import time
import warnings
from datetime import datetime, timezone

import pytest
import requests


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402


def make_services():
    return defaultdict(generator.make_service_record)


def test_get_root_domain_handles_multi_label_cc_tld_without_psl(monkeypatch):
    monkeypatch.setattr(generator, "get_public_suffix_rules", lambda: None)
    assert generator.get_root_domain("store.example.co.uk") == "example.co.uk"


def test_load_custom_domains_merges_multiple_files(tmp_path, monkeypatch):
    first = tmp_path / "custom_a.json"
    second = tmp_path / "custom_b.json"
    first.write_text('{"alpha": ["example.com"]}\n', encoding="utf-8")
    second.write_text('{"beta": {"category": "dns", "domains": ["dns.example.com"]}}\n', encoding="utf-8")

    monkeypatch.setattr(generator, "CUSTOM_DOMAINS_FILES", [first, second])
    data = generator.load_custom_domains()

    assert data["alpha"] == ["example.com"]
    assert data["beta"]["domains"] == ["dns.example.com"]


def test_apply_custom_domains_preserves_dns_hosts():
    services = make_services()
    generator.apply_custom_domains(
        services,
        {
            "googleDNS": {
                "category": "DNS",
                "name": "Google DNS",
                "domains": ["dns.google.com"],
            }
        },
    )

    assert services["googleDNS"]["group"] == "dns"
    assert services["googleDNS"]["preserve_subdomains"] is True
    assert services["googleDNS"]["domains"] == {"dns.google.com"}


def test_extract_domains_from_urlhaus_skips_comment_banner():
    csv_text = """################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-04-24 15:10:10","https://innercoupon.foam-take.in.net/path","online","","malware_download","","","anonymous"
"2","2026-04-24 15:10:10","http://192.0.2.55:8080/payload","online","","malware_download","","","anonymous"
"""

    assert generator.extract_domains_from_urlhaus(csv_text) == {"innercoupon.foam-take.in.net"}


def test_public_policy_excludes_only_the_github_apex():
    services = make_services()
    for name, group in (("urlhaus", "malware"), ("blp_tracking", "tracking")):
        services[name]["group"] = group
        services[name]["domains"].update({"github.com", "fixture.github.com", "other.example"})

    generator.apply_source_policies(services, generator.load_source_policies())

    for service in services.values():
        assert service["domains"] == {"fixture.github.com", "other.example"}


def test_normalize_domains_applies_exclusion_after_root_collapse(tmp_path):
    """A listed subdomain must not collapse back into an excluded apex."""
    domains = {"collector.github.com", "github.com", "other.example"}

    collapsed = generator.normalize_domains(domains, False, {"github.com"})
    assert collapsed == ["other.example"]

    exact = generator.normalize_domains(domains, True, {"github.com"})
    assert exact == ["collector.github.com", "other.example"]

    output = tmp_path / "tracking.txt"
    generator.write_domain_file(output, domains, "header", exclude_exact={"github.com"})
    published = [line for line in output.read_text().splitlines() if line.startswith("0.0.0.0 ")]
    assert published == ["0.0.0.0 other.example"]


def test_write_output_file_passes_exclusion_to_rpz_writer(tmp_path):
    profile = {"format": "rpz", "name": "security", "path": "rpz"}
    output = tmp_path / "security.rpz"

    generator.write_output_file(
        profile,
        output,
        {"collector.github.com", "github.com"},
        "header",
        preserve_subdomains=True,
        exclude_exact={"github.com"},
    )

    text = output.read_text()
    assert "collector.github.com" in text
    assert " github.com " not in text and "CNAME ." in text


def test_apply_source_policies_filters_suffixes_and_sets_exact_mode():
    services = make_services()
    services["netflix"]["group"] = "streaming"
    services["netflix"]["name"] = "Netflix"
    services["netflix"]["domains"].update(
        {
            "netflix.com",
            "video-edge.edgesuite.net",
            "bucket.s3.amazonaws.com",
        }
    )
    services["googleDNS"]["group"] = "dns"
    services["googleDNS"]["name"] = "Google DNS"
    services["googleDNS"]["domains"].add("dns.google.com")

    policies = {
        "defaults": {"mode": "registrable"},
        "categories": {
            "streaming": {
                "exclude_suffix": ["edgesuite.net", "s3.amazonaws.com"],
            },
            "dns": {"mode": "exact"},
        },
        "services": {},
    }

    generator.apply_source_policies(services, policies)

    assert services["netflix"]["domains"] == {"netflix.com"}
    assert services["netflix"]["preserve_subdomains"] is False
    assert services["googleDNS"]["preserve_subdomains"] is True


def test_apply_source_policies_filters_dating_shared_infra():
    services = make_services()
    services["bumble"]["group"] = "dating"
    services["bumble"]["name"] = "Bumble"
    services["bumble"]["domains"].update(
        {
            "bumble.com",
            "api-3cdad91c.sendbird.com",
            "hinge-ue1-prod-cli-public-downloads.s3.amazonaws.com",
            "bumble-api.arkoselabs.com",
        }
    )

    policies = {
        "defaults": {"mode": "registrable"},
        "categories": {
            "dating": {
                "exclude_suffix": [
                    "amazonaws.com",
                    "arkoselabs.com",
                    "sendbird.com",
                ]
            }
        },
        "services": {},
    }

    generator.apply_source_policies(services, policies)

    assert services["bumble"]["domains"] == {"bumble.com"}


def test_add_shadowwhisperer_dating_domains_splits_into_native_services():
    services = make_services()
    services["tinder"]["group"] = "dating"
    services["tinder"]["name"] = "Tinder"
    services["tinder"]["domains"].add("gotinder.com")

    added = generator.add_shadowwhisperer_dating_domains(
        services,
        {
            "tinder.com",
            "pof.com",
            "weareher.com",
            "eharmony.com",
            "eharmony.co.uk",
        },
    )

    assert added == 5
    assert services["tinder"]["domains"] == {"gotinder.com", "tinder.com"}
    assert services["plenty_of_fish"]["name"] == "Plenty of Fish"
    assert services["plenty_of_fish"]["domains"] == {"pof.com"}
    assert services["her"]["name"] == "HER"
    assert services["her"]["domains"] == {"weareher.com"}
    assert services["eharmony"]["name"] == "eHarmony"
    assert services["eharmony"]["domains"] == {"eharmony.com", "eharmony.co.uk"}


def test_add_shadowwhisperer_dating_domains_groups_numbered_rdv_sites():
    services = make_services()

    added = generator.add_shadowwhisperer_dating_domains(
        services,
        {
            "rdv01.fr",
            "rdv38.fr",
            "rdv98.fr",
        },
    )

    assert added == 3
    assert "rdv" in services
    assert services["rdv"]["name"] == "RDV"
    assert services["rdv"]["domains"] == {"rdv01.fr", "rdv38.fr", "rdv98.fr"}


def test_add_shadowwhisperer_dating_domains_groups_numbered_dial_family():
    services = make_services()

    added = generator.add_shadowwhisperer_dating_domains(
        services,
        {
            "dial01.fr",
            "dial38.fr",
            "dial95.fr",
        },
    )

    assert added == 3
    assert services["dial"]["name"] == "Dial"
    assert services["dial"]["domains"] == {"dial01.fr", "dial38.fr", "dial95.fr"}


def test_add_shadowwhisperer_dating_domains_keeps_one_off_numbered_domain_separate():
    services = make_services()

    added = generator.add_shadowwhisperer_dating_domains(
        services,
        {
            "single01.example",
        },
    )

    assert added == 1
    assert "single01" in services
    assert services["single01"]["domains"] == {"single01.example"}


def test_apply_source_policies_filters_public_suffix_entries():
    services = make_services()
    services["hagezi_urlshortener"]["group"] = "url_shortener"
    services["hagezi_urlshortener"]["name"] = "HaGeZi URL Shortener"
    services["hagezi_urlshortener"]["domains"].update(
        {
            "bit.ly",
            "gov.tw",
            "now.sh",
        }
    )

    policies = {
        "defaults": {
            "mode": "registrable",
            "forbid_public_suffix_entries": True,
        },
        "categories": {
            "url_shortener": {
                "mode": "exact",
                "allow_shared_hosts": True,
            }
        },
        "services": {},
    }

    generator.apply_source_policies(services, policies)

    assert services["hagezi_urlshortener"]["preserve_subdomains"] is True
    assert services["hagezi_urlshortener"]["domains"] == {"bit.ly"}


def test_security_profile_preserves_exact_hosts_and_excludes_non_security_groups():
    services = make_services()
    services["openphish"]["group"] = "phishing"
    services["openphish"]["name"] = "OpenPhish"
    services["openphish"]["domains"].add("login.example.com")
    services["steam"]["group"] = "gaming"
    services["steam"]["name"] = "Steam"
    services["steam"]["domains"].add("store.steampowered.com")

    security_profile = generator.get_output_profile("security")

    assert generator.should_include_in_profile("openphish", services["openphish"], security_profile) is True
    assert generator.should_include_in_profile("steam", services["steam"], security_profile) is False
    assert generator.preserve_subdomains_for_profile("openphish", services["openphish"], security_profile) is True


def test_write_rpz_file_uses_exact_mode_without_wildcard(tmp_path):
    output = tmp_path / "security.rpz"

    count, _ = generator.write_rpz_file(
        output,
        {"login.microsoftonline.com"},
        header="; test",
        preserve_subdomains=True,
    )

    content = output.read_text(encoding="utf-8")
    assert count == 1
    assert "login.microsoftonline.com CNAME ." in content
    assert "*.login.microsoftonline.com CNAME ." not in content


def test_write_rpz_file_uses_wildcard_for_registrable_domains(tmp_path, monkeypatch):
    monkeypatch.setattr(generator, "get_public_suffix_rules", lambda: None)
    output = tmp_path / "services.rpz"

    count, _ = generator.write_rpz_file(
        output,
        {"store.example.co.uk"},
        header="; test",
        preserve_subdomains=False,
    )

    content = output.read_text(encoding="utf-8")
    assert count == 1
    assert "example.co.uk CNAME ." in content
    assert "*.example.co.uk CNAME ." in content


# -----------------------------
# Output safety (issue #8): never destroy a published file
# -----------------------------
def test_atomic_write_text_keeps_previous_file_when_render_fails(tmp_path, monkeypatch):
    target = tmp_path / "list.txt"
    target.write_text("previous run\n", encoding="utf-8")

    real_write_text = Path.write_text

    def exploding_write_text(self, data, *args, **kwargs):
        if self.name.startswith(".list.txt"):
            raise OSError("disk full")
        return real_write_text(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", exploding_write_text)

    try:
        generator.atomic_write_text(target, "new run\n")
    except OSError:
        pass
    else:
        raise AssertionError("expected the write failure to propagate")

    assert target.read_text(encoding="utf-8") == "previous run\n"
    assert not (tmp_path / ".list.txt.tmp").exists()


def test_atomic_write_text_replaces_existing_file(tmp_path):
    target = tmp_path / "list.txt"
    target.write_text("previous run\n", encoding="utf-8")

    generator.atomic_write_text(target, "new run\n")

    assert target.read_text(encoding="utf-8") == "new run\n"
    assert list(tmp_path.iterdir()) == [target]


def test_prune_stale_outputs_removes_only_unwritten_files(tmp_path, monkeypatch):
    lists_dir = tmp_path / "lists"
    categories_dir = tmp_path / "categories"
    recommended_dir = tmp_path / "recommended"
    for path in (
        lists_dir / "abuse" / "kept.txt",
        lists_dir / "abuse" / "gone.txt",
        categories_dir / "kept.txt",
        categories_dir / "stale.txt",
        recommended_dir / "bundle.txt",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")

    profile = {
        "lists_dir": lists_dir,
        "categories_dir": categories_dir,
        "recommended_dir": recommended_dir,
        "file_extension": ".txt",
    }
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)

    removed = generator.prune_stale_outputs(
        "services",
        {lists_dir / "abuse" / "kept.txt", categories_dir / "kept.txt", recommended_dir / "bundle.txt"},
    )

    assert sorted(p.name for p in removed) == ["gone.txt", "stale.txt"]
    assert (lists_dir / "abuse" / "kept.txt").exists()
    assert not (lists_dir / "abuse" / "gone.txt").exists()
    assert (categories_dir / "kept.txt").exists()
    assert (recommended_dir / "bundle.txt").exists()


def test_generate_profile_outputs_does_not_clear_before_writing(tmp_path, monkeypatch):
    profile = {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": ".txt",
        "format": "hosts",
        "include_groups": None,
        "force_exact_groups": set(),
        "recommended_bundles": [],
    }
    existing = profile["lists_dir"] / "malware" / "threatfox.txt"
    existing.parent.mkdir(parents=True, exist_ok=True)
    existing.write_text("0.0.0.0 previous.example\n", encoding="utf-8")

    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)

    services = make_services()
    services["threatfox"] = {
        "group": "malware",
        "name": "ThreatFox",
        "domains": {"fresh.example"},
        "source_urls": {"https://feeds.example.invalid/threatfox.txt"},
    }

    generator.generate_profile_outputs("services", services, "2026-12-06 00:00:00 UTC")

    assert "fresh.example" in existing.read_text(encoding="utf-8")
    assert "previous.example" not in existing.read_text(encoding="utf-8")


def test_generate_profile_outputs_keeps_old_files_when_a_write_fails(tmp_path, monkeypatch):
    profile = {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": ".txt",
        "format": "hosts",
        "include_groups": None,
        "force_exact_groups": set(),
        "recommended_bundles": [],
    }
    previous = profile["lists_dir"] / "malware" / "threatfox.txt"
    previous.parent.mkdir(parents=True, exist_ok=True)
    previous.write_text("0.0.0.0 previous.example\n", encoding="utf-8")

    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)
    monkeypatch.setattr(generator, "write_output_file", lambda *a, **k: (_ for _ in ()).throw(ValueError("oversize")))

    services = make_services()
    services["threatfox"] = {"group": "malware", "name": "ThreatFox", "domains": {"fresh.example"}}

    try:
        generator.generate_profile_outputs("services", services, "2026-12-06 00:00:00 UTC")
    except RuntimeError as exc:
        assert "refusing to prune" in str(exc)
    else:
        raise AssertionError("expected a write failure to abort the profile")

    assert previous.read_text(encoding="utf-8") == "0.0.0.0 previous.example\n"


def test_assert_no_source_failures_names_every_dead_source():
    failures = [
        {"url": "https://threatfox.abuse.ch/export/json/domains/recent/", "reason": "410 Gone"},
        {"url": "https://urlhaus.abuse.ch/downloads/csv_recent/", "reason": "410 Gone"},
    ]

    try:
        generator.assert_no_source_failures(failures)
    except generator.SourceUnavailableError as exc:
        message = str(exc)
        assert "2 required source(s)" in message
        assert "threatfox.abuse.ch" in message
        assert "urlhaus.abuse.ch" in message
    else:
        raise AssertionError("expected SourceUnavailableError")

    generator.assert_no_source_failures([])


def test_record_source_failure_deduplicates_and_can_be_cleared(monkeypatch):
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    generator.record_source_failure("https://a.example/feed", "timeout")
    generator.record_source_failure("https://a.example/feed", "410 Gone")

    assert generator.SOURCE_FAILURES == [
        {"url": "https://a.example/feed", "reason": "410 Gone", "service": None}
    ]

    generator.clear_source_failure("https://a.example/feed")

    assert generator.SOURCE_FAILURES == []
    generator.assert_no_source_failures()


# -----------------------------
# Required vs optional sources (issue #9)
# -----------------------------
def make_policies():
    return {
        "defaults": {"required": True},
        "categories": {},
        "services": {
            "core_list": {"group": "malware", "must_exist": True},
            "flaky_feed": {"group": "malware", "must_exist": True, "required": False},
        },
    }


def test_required_source_failure_aborts_build_naming_only_that_source():
    failures = [
        {"url": "https://core.example/list.txt", "reason": "500 Server Error", "service": "core_list"},
        {"url": "https://flaky.example/feed", "reason": "410 Gone", "service": "flaky_feed"},
    ]

    try:
        generator.assert_no_source_failures(failures, make_policies())
    except generator.SourceUnavailableError as exc:
        message = str(exc)
        assert "1 required source(s)" in message
        assert "core.example" in message
        assert "flaky.example" not in message
    else:
        raise AssertionError("expected SourceUnavailableError for a required source")


def test_optional_source_failure_is_tolerated_and_reported():
    failures = [{"url": "https://flaky.example/feed", "reason": "410 Gone", "service": "flaky_feed"}]

    optional = generator.assert_no_source_failures(failures, make_policies())

    assert [item["service"] for item in optional] == ["flaky_feed"]


def test_too_many_optional_failures_aborts_build():
    failures = [
        {"url": f"https://flaky{i}.example/feed", "reason": "timeout", "service": "flaky_feed"}
        for i in range(generator.MAX_OPTIONAL_SOURCE_FAILURES + 1)
    ]

    try:
        generator.assert_no_source_failures(failures, make_policies())
    except generator.SourceUnavailableError as exc:
        assert "optional source(s) could not be read" in str(exc)
    else:
        raise AssertionError("expected SourceUnavailableError when too many optional feeds fail")


def test_untagged_failure_is_treated_as_required():
    failures = [{"url": "https://unknown.example/feed", "reason": "boom"}]

    try:
        generator.assert_no_source_failures(failures, make_policies())
    except generator.SourceUnavailableError as exc:
        assert "required source(s)" in str(exc)
    else:
        raise AssertionError("an untagged failure must not be assumed optional")


def test_is_source_required_inherits_from_defaults():
    policies = make_policies()
    assert generator.is_source_required("core_list", policies) is True
    assert generator.is_source_required("flaky_feed", policies) is False
    assert generator.is_source_required("unlisted_service", policies) is True


def test_prune_keeps_previous_output_of_an_unavailable_source(tmp_path, monkeypatch):
    lists_dir = tmp_path / "lists"
    categories_dir = tmp_path / "categories"
    recommended_dir = tmp_path / "recommended"
    stale = lists_dir / "malware" / "flaky_feed.txt"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("0.0.0.0 still-blocked.example\n", encoding="utf-8")
    orphan = lists_dir / "malware" / "removed_source.txt"
    orphan.write_text("0.0.0.0 old.example\n", encoding="utf-8")

    profile = {
        "lists_dir": lists_dir,
        "categories_dir": categories_dir,
        "recommended_dir": recommended_dir,
        "file_extension": ".txt",
    }
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", {"flaky_feed"})

    removed = generator.prune_stale_outputs("services", set())

    assert [path.name for path in removed] == ["removed_source.txt"]
    assert stale.exists()
    assert not orphan.exists()


def test_validate_skips_required_file_check_for_unavailable_source(tmp_path, monkeypatch):
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import validate_lists

    profile = {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "include_groups": None,
        "file_extension": ".txt",
    }
    policies = make_policies()

    without_outage = validate_lists.expected_service_paths(policies, profile)
    with_outage = validate_lists.expected_service_paths(
        policies, profile, {"flaky_feed": {"service": "flaky_feed", "url": "u", "reason": "410"}}
    )

    assert [service for _, service, _ in without_outage] == ["core_list", "flaky_feed"]
    assert [service for _, service, _ in with_outage] == ["core_list"]


# -----------------------------
# Per-source minimum entry count (issue #10)
# -----------------------------
def make_floor_policies(min_entries=100, required=True):
    return {
        "defaults": {"required": True},
        "categories": {},
        "services": {
            "tiny_source": {
                "group": "malware",
                "required": required,
                "min_entries": min_entries,
            },
        },
    }


def test_below_min_entries_is_refused_naming_source_and_count(monkeypatch):
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    payload = "0.0.0.0 gate.example\n0.0.0.0 error.example\n0.0.0.0 login.example\n"
    services = make_services()
    services["tiny_source"]["group"] = "malware"
    services["tiny_source"]["domains"].update(generator.extract_domains_from_hosts_file(payload))

    dropped = generator.enforce_min_entries(services, make_floor_policies())

    assert dropped == ["tiny_source"]
    assert "tiny_source" not in services

    try:
        generator.assert_no_source_failures(policies=make_floor_policies())
    except generator.SourceUnavailableError as exc:
        message = str(exc)
        assert "tiny_source" in message
        assert "parsed 3 entries" in message
        assert "min_entries 100" in message
    else:
        raise AssertionError("expected the gate page to be refused")


def test_source_at_or_above_min_entries_is_kept(monkeypatch):
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    services = make_services()
    services["tiny_source"]["group"] = "malware"
    services["tiny_source"]["domains"].update({f"host{index}.example" for index in range(3)})

    dropped = generator.enforce_min_entries(services, make_floor_policies(min_entries=3))

    assert dropped == []
    assert "tiny_source" in services
    assert generator.SOURCE_FAILURES == []


def test_already_failed_source_is_not_counted_twice(monkeypatch):
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    generator.record_source_failure("https://tiny.example/feed", "500 Server Error", "tiny_source")

    services = make_services()
    services["tiny_source"]["group"] = "malware"

    dropped = generator.enforce_min_entries(services, make_floor_policies())

    assert dropped == ["tiny_source"]
    assert len(generator.SOURCE_FAILURES) == 1


def test_gate_page_never_replaces_a_published_list(tmp_path, monkeypatch):
    profile = {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "recommended_dir": tmp_path / "recommended",
        "file_extension": ".txt",
        "format": "hosts",
        "include_groups": None,
        "force_exact_groups": set(),
        "recommended_bundles": [],
    }
    published = profile["lists_dir"] / "malware" / "tiny_source.txt"
    published.parent.mkdir(parents=True, exist_ok=True)
    published.write_text("0.0.0.0 previous.example\n", encoding="utf-8")

    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", {"tiny_source"})

    services = make_services()
    services["tiny_source"]["group"] = "malware"
    services["tiny_source"]["domains"].update({"gate.example", "error.example", "login.example"})

    policies = make_floor_policies(required=False)
    generator.enforce_min_entries(services, policies)
    optional = generator.assert_no_source_failures(policies=policies)
    assert [item["service"] for item in optional] == ["tiny_source"]

    generator.generate_profile_outputs("services", services, "2026-12-06 00:00:00 UTC")

    assert published.read_text(encoding="utf-8") == "0.0.0.0 previous.example\n"


def make_http_response(status_code: int) -> "requests.Response":
    response = requests.Response()
    response.status_code = status_code
    response.url = "https://gone.example/feed.txt"
    response._content = b"gone"
    return response


def test_fetch_with_retry_fails_fast_on_permanent_client_error(monkeypatch, caplog):
    calls = []
    sleeps = []

    def fake_get(url, timeout=None, headers=None):  # noqa: ARG001
        calls.append(url)
        return make_http_response(410)

    monkeypatch.setattr(generator.requests, "get", fake_get)
    monkeypatch.setattr(time, "sleep", lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    with caplog.at_level(logging.ERROR, logger="generator"):
        result = generator.fetch_with_retry("https://gone.example/feed.txt")

    assert result is None
    assert len(calls) == 1
    assert sleeps == []
    assert any(
        "Permanent HTTP 410" in record.message and "not retrying" in record.message
        for record in caplog.records
    )
    assert [entry["url"] for entry in generator.SOURCE_FAILURES] == [
        "https://gone.example/feed.txt"
    ]


def test_fetch_with_retry_still_retries_transient_server_error(monkeypatch):
    calls = []
    sleeps = []

    def fake_get(url, timeout=None, headers=None):  # noqa: ARG001
        calls.append(url)
        return make_http_response(503)

    monkeypatch.setattr(generator.requests, "get", fake_get)
    monkeypatch.setattr(time, "sleep", lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    assert generator.fetch_with_retry("https://gone.example/feed.txt") is None
    assert len(calls) == generator.MAX_RETRIES
    assert len(sleeps) == generator.MAX_RETRIES - 1


@pytest.mark.parametrize("status_code", [408, 429])
def test_fetch_with_retry_retries_retryable_client_errors(monkeypatch, status_code):
    calls = []

    def fake_get(url, timeout=None, headers=None):  # noqa: ARG001
        calls.append(url)
        return make_http_response(status_code)

    monkeypatch.setattr(generator.requests, "get", fake_get)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    assert generator.fetch_with_retry("https://gone.example/feed.txt") is None
    assert len(calls) == generator.MAX_RETRIES


def test_fetch_with_retry_still_retries_connection_errors(monkeypatch):
    calls = []

    def fake_get(url, timeout=None, headers=None):  # noqa: ARG001
        calls.append(url)
        raise requests.exceptions.ConnectionError("connection reset")

    monkeypatch.setattr(generator.requests, "get", fake_get)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])

    assert generator.fetch_with_retry("https://gone.example/feed.txt") is None
    assert len(calls) == generator.MAX_RETRIES


def _soa_serial(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if "IN SOA" in line:
            return int(line.split()[-5])
    raise AssertionError(f"no SOA record in {path}")


def test_rpz_serial_is_strictly_increasing_within_the_same_hour():
    generator._LAST_RPZ_SERIAL = 0
    moment = datetime(2026, 12, 6, 12, 5, tzinfo=timezone.utc)

    first = generator.rpz_serial(moment)
    second = generator.rpz_serial(moment)

    # Two runs in the same hour used to emit one identical YYYYMMDDHH value.
    assert first == int(moment.timestamp())
    assert second == first + 1
    assert 0 < first < 2**32


def test_write_rpz_file_serial_changes_between_consecutive_runs(tmp_path):
    generator._LAST_RPZ_SERIAL = 0
    first = tmp_path / "first.rpz"
    second = tmp_path / "second.rpz"

    generator.write_rpz_file(first, {"example.com"})
    generator.write_rpz_file(second, {"example.com"})

    serial_a = _soa_serial(first)
    serial_b = _soa_serial(second)
    assert serial_a != serial_b
    assert serial_b > serial_a


def test_generator_writes_rpz_and_run_summary_without_deprecation_warnings(tmp_path):
    generator._LAST_RPZ_SERIAL = 0
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        generator.write_rpz_file(tmp_path / "a.rpz", {"example.com"})
        summary = generator.build_run_summary()

    assert summary["generated_at"].endswith(" UTC")


def test_pipeline_scripts_do_not_call_deprecated_utcnow():
    for script in sorted((REPO_ROOT / "scripts").glob("*.py")):
        source = script.read_text(encoding="utf-8")
        assert ".utcnow(" not in source, f"{script.name} still calls datetime.utcnow()"


def test_source_headers_is_empty_without_an_abuse_ch_key(monkeypatch):
    monkeypatch.delenv(generator.ABUSE_CH_AUTH_KEY_ENV, raising=False)
    assert generator.source_headers(generator.THREATFOX_URL) == {}
    assert generator.source_headers(generator.URLHAUS_URL) == {}


def test_source_headers_sends_the_key_to_abuse_ch_hosts_only(monkeypatch):
    monkeypatch.setenv(generator.ABUSE_CH_AUTH_KEY_ENV, "test-key")
    for url in (
        generator.THREATFOX_URL,
        generator.URLHAUS_URL,
        generator.SSLBL_URL,
        "https://abuse.ch/some/export",
    ):
        assert generator.source_headers(url) == {"Auth-Key": "test-key"}, url
    # The key must not leak to third-party mirrors or CDNs.
    for url in (
        generator.PHISHTANK_URL,
        generator.ADGUARD_URL,
        "https://notabuse.ch.example.org/x",
    ):
        assert generator.source_headers(url) == {}, url


def test_fetch_with_retry_attaches_the_source_headers(monkeypatch):
    monkeypatch.setenv(generator.ABUSE_CH_AUTH_KEY_ENV, "test-key")
    seen = {}

    class Response:
        def raise_for_status(self):
            return None

        text = "ok"

    def fake_get(url, timeout=None, headers=None):
        seen["url"] = url
        seen["headers"] = headers
        return Response()

    monkeypatch.setattr(generator.requests, "get", fake_get)
    assert generator.fetch_with_retry(generator.URLHAUS_URL) == "ok"
    assert seen["headers"] == {"Auth-Key": "test-key"}
