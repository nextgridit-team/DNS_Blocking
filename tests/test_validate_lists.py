"""Unit coverage for the post-generation validator.

``scripts/validate_lists.py`` decides whether a run's output is publishable,
and nothing tested it: a validator that stopped reporting a missing required
file, a domain-count drift over the policy limit or an excluded domain would
keep every run green while the published tree rotted.
"""

import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402
import validate_lists  # noqa: E402


def make_profile(tmp_path: Path) -> dict:
    return {
        "lists_dir": tmp_path / "lists",
        "categories_dir": tmp_path / "categories",
        "include_groups": None,
        "file_extension": ".txt",
        "format": "hosts",
        "force_exact_groups": set(),
        "force_exact_services": set(),
        "quality_report_path": tmp_path / "quality_report.json",
    }


def make_policies(**service_policy) -> dict:
    policy = {"group": "malware"}
    policy.update(service_policy)
    return {
        "defaults": {},
        "categories": {},
        "services": {"core_list": policy},
    }


def write_hosts(path: Path, domains) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"0.0.0.0 {domain}\n" for domain in domains),
        encoding="utf-8",
    )
    return path


def test_missing_required_file_is_reported(tmp_path, monkeypatch):
    profile = make_profile(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)

    report, issues = validate_lists.validate_profile("services", make_policies(must_exist=True))

    messages = [issue["message"] for issue in issues]
    assert "required generated file is missing" in messages
    assert report["status"] == "failed"
    assert any(issue["service"] == "core_list" for issue in issues)


def test_present_required_file_is_accepted(tmp_path, monkeypatch):
    profile = make_profile(tmp_path)
    write_hosts(profile["lists_dir"] / "malware" / "core_list.txt", ["one.com", "two.com"])
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    # No HEAD baseline for a file outside the repo.
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)

    _, issues = validate_lists.validate_profile("services", make_policies(must_exist=True))

    assert issues == []


def test_drift_over_the_limit_is_reported(tmp_path, monkeypatch):
    policy = make_policies(max_delta_pct=50, min_baseline_count_for_delta=5)
    profile = make_profile(tmp_path)
    target = write_hosts(
        profile["lists_dir"] / "malware" / "core_list.txt",
        [f"domain{i}.com" for i in range(20)],
    )
    # HEAD published 10 domains; 20 today is a 100% jump, above the 50% limit.
    baseline = "".join(f"0.0.0.0 domain{i}.com\n" for i in range(10))
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: baseline)

    summary, issues = validate_lists.validate_file(target, "services", profile, policy)

    assert summary["baseline_count"] == 10
    assert summary["delta_pct"] == 100.0
    assert [issue["message"] for issue in issues] == [
        "domain count drift 100.0% exceeds limit 50%"
    ]


def test_drift_within_the_limit_is_accepted(tmp_path, monkeypatch):
    policy = make_policies(max_delta_pct=50, min_baseline_count_for_delta=5)
    profile = make_profile(tmp_path)
    target = write_hosts(
        profile["lists_dir"] / "malware" / "core_list.txt",
        [f"domain{i}.com" for i in range(10)],
    )
    baseline = "".join(f"0.0.0.0 domain{i}.com\n" for i in range(10))
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: baseline)

    _, issues = validate_lists.validate_file(target, "services", profile, policy)

    assert issues == []


def test_excluded_domain_still_present_is_reported(tmp_path, monkeypatch):
    policy = make_policies(exclude_exact=["bad.com"])
    profile = make_profile(tmp_path)
    target = write_hosts(
        profile["lists_dir"] / "malware" / "core_list.txt",
        ["good.com", "bad.com"],
    )
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)

    _, issues = validate_lists.validate_file(target, "services", profile, policy)

    assert [issue["message"] for issue in issues] == [
        "excluded exact domain 'bad.com' is still present"
    ]


def test_excluded_suffix_still_present_is_reported(tmp_path, monkeypatch):
    policy = make_policies(exclude_suffix=["amazonaws.com"])
    profile = make_profile(tmp_path)
    target = write_hosts(
        profile["lists_dir"] / "malware" / "core_list.txt",
        ["bucket.amazonaws.com"],
    )
    policy["defaults"] = {"mode": "exact"}
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)

    _, issues = validate_lists.validate_file(target, "services", profile, policy)

    assert [issue["message"] for issue in issues] == [
        "excluded suffix 'amazonaws.com' matched 'bucket.amazonaws.com'"
    ]


def test_hosts_parser_reports_malformed_lines():
    domains, errors = validate_lists.parse_domains_from_hosts_text(
        "# comment\n0.0.0.0 good.com\n127.0.0.1 bad.com\n0.0.0.0 \n"
    )

    assert domains == ["good.com"]
    # A bare prefix line is rejected as malformed rather than parsed as an
    # empty domain: the line is stripped before the prefix check.
    assert errors == [
        "line 3: expected '0.0.0.0 <domain>'",
        "line 4: expected '0.0.0.0 <domain>'",
    ]


def test_rpz_parser_dedupes_and_strips_wildcards():
    domains, errors = validate_lists.parse_domains_from_rpz_text(
        "$TTL 60\n@ SOA localhost. root.localhost. 1 3600 600 86400 60\n"
        "*.wild.example CNAME .\nwild.example CNAME .\nplain.example CNAME .\n"
        "broken.example A 1.2.3.4\n"
    )

    assert domains == ["wild.example", "plain.example"]
    assert errors == ["line 6: expected '<domain> CNAME .'"]


# The drift gate compares a file against the last committed generation, so it
# cannot tell an upstream expansion from an upstream bug by itself. When the
# growth is real the cap is raised for that one service; these tests pin that
# exception to the growth it was raised for, and keep it from becoming a blanket
# loosening.
#
# Recorded instance (#163): the AdGuard service registry's Mastodon entry grew
# from the 97 registrable domains published on 2026-12-15 to 199, a 105.15% jump
# that the default 50% cap refused, which stopped every other feed from
# publishing for two days.
RECORDED_MASTODON_COUNTS = (97, 199)


def _recorded_mastodon_delta_pct() -> float:
    before, after = RECORDED_MASTODON_COUNTS
    return round(abs(after - before) * 100 / before, 2)


def test_the_recorded_mastodon_growth_is_what_the_default_cap_refused():
    """The premise of the exception: the default cap is what stopped the run."""
    policies = generator.load_source_policies()
    defaults = generator.merge_policy_layers(policies.get("defaults"))

    assert _recorded_mastodon_delta_pct() > defaults["max_delta_pct"]


def test_the_mastodon_override_admits_the_recorded_growth():
    policies = generator.load_source_policies()
    cap = generator.get_effective_policy(policies, "social_network", "mastodon")[
        "max_delta_pct"
    ]

    assert cap is not None, "mastodon has no drift cap, so nothing would stop a bad build"
    assert _recorded_mastodon_delta_pct() <= cap, (
        f"cap {cap}% still refuses the verified expansion of "
        f"{_recorded_mastodon_delta_pct()}%"
    )


def test_the_grant_lives_in_the_services_layer_not_in_the_defaults():
    """The exception is attributed to the service it names, not to the tree."""
    policies = generator.load_source_policies()
    defaults = generator.merge_policy_layers(policies.get("defaults"))
    cap = generator.get_effective_policy(policies, "social_network", "mastodon")[
        "max_delta_pct"
    ]

    assert policies["services"]["mastodon"]["max_delta_pct"] == cap, (
        "mastodon's cap is not the one its own services-layer entry states"
    )
    assert defaults["max_delta_pct"] < cap, (
        "the default already admits the growth, so the per-service grant is dead code"
    )


def test_the_drift_gate_still_stops_mastodon_above_its_cap(tmp_path, monkeypatch):
    """The exception moves the threshold; it does not remove it."""
    policies = generator.load_source_policies()
    cap = generator.get_effective_policy(policies, "social_network", "mastodon")[
        "max_delta_pct"
    ]
    profile = make_profile(tmp_path)
    before, _ = RECORDED_MASTODON_COUNTS
    tripled = before * 3
    target = write_hosts(
        profile["lists_dir"] / "social_network" / "mastodon.txt",
        [f"instance{i}.example" for i in range(tripled)],
    )
    baseline = "".join(f"0.0.0.0 instance{i}.example\n" for i in range(before))
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: baseline)

    summary, issues = validate_lists.validate_file(target, "services", profile, policies)

    assert summary["delta_pct"] == 200.0
    assert summary["delta_pct"] > cap
    assert [issue["message"] for issue in issues] == [
        f"domain count drift 200.0% exceeds limit {cap}%"
    ]


def test_the_feed_status_page_states_the_cap_in_force():
    """The page's number is read back from the policy, not quoted by hand."""
    policies = generator.load_source_policies()
    cap = generator.get_effective_policy(policies, "social_network", "mastodon")[
        "max_delta_pct"
    ]
    text = (REPO_ROOT / "FEED_STATUS.md").read_text(encoding="utf-8")

    assert f"`max_delta_pct: {cap}`" in text, (
        "FEED_STATUS.md no longer states the mastodon cap the policy applies"
    )
