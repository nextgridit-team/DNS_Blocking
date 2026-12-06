from pathlib import Path
import json
import sys

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_twisted  # noqa: E402


def test_normalize_domain_handles_urls():
    assert generate_twisted.normalize_domain("https://login.microsoftonline.com/path") == "login.microsoftonline.com"
    assert generate_twisted.normalize_domain("paypal.com.") == "paypal.com"


def test_merge_target_config_normalizes_domains_and_defaults():
    merged = generate_twisted.merge_target_config(
        {
            "category": "brand_impersonation",
            "threads": 4,
            "require_dns_records": True,
        },
        {
            "service_id": "paypal",
            "name": "PayPal",
            "seed_domains": ["paypal.com", "https://www.paypal.com"],
        },
    )

    assert merged["service_id"] == "paypal"
    assert merged["threads"] == 4
    assert merged["category"] == "brand_impersonation"
    assert merged["seed_domains"] == ["paypal.com", "www.paypal.com"]


def test_resolve_jobs_prefers_cli_then_env_then_default(monkeypatch):
    monkeypatch.delenv("DNSTWIST_JOBS", raising=False)
    assert generate_twisted.resolve_jobs(None) == generate_twisted.DEFAULT_JOBS

    monkeypatch.setenv("DNSTWIST_JOBS", "3")
    assert generate_twisted.resolve_jobs(None) == 3
    assert generate_twisted.resolve_jobs(4) == 4


def test_filter_dnstwist_results_excludes_seeds_and_suffixes():
    target = {
        "seed_domains": ["microsoft.com", "office.com"],
        "require_dns_records": True,
        "exclude_exact": ["paypa1.com"],
        "exclude_suffix": ["example.net"],
    }

    results = [
        {"domain": "microsoft.com", "dns_a": ["1.1.1.1"]},
        {"domain": "micr0soft.com", "dns_a": ["1.1.1.1"]},
        {"domain": "paypa1.com", "dns_a": ["1.1.1.1"]},
        {"domain": "portal.example.net", "dns_ns": ["ns1.example.net"]},
        {"domain": "office-login.com"},
    ]

    assert generate_twisted.filter_dnstwist_results(results, target) == {"micr0soft.com"}


def test_filter_dnstwist_results_keeps_exact_hosts():
    target = {
        "seed_domains": ["dropbox.com"],
        "require_dns_records": True,
        "exclude_exact": [],
        "exclude_suffix": [],
    }

    results = [
        {"domain": "login-dropbox.com", "dns_a": ["1.1.1.1"]},
        {"domain": "secure.dropbox-login.com", "dns_ns": ["ns1.example.com"]},
    ]

    assert generate_twisted.filter_dnstwist_results(results, target) == {
        "login-dropbox.com",
        "secure.dropbox-login.com",
    }


def test_filter_dnstwist_results_ignores_dns_failure_markers():
    target = {
        "seed_domains": ["adobe.com"],
        "require_dns_records": True,
        "exclude_exact": [],
        "exclude_suffix": [],
    }

    results = [
        {"domain": "ad0be.com", "dns_a": ["!ServFail"], "dns_aaaa": ["!ServFail"], "dns_ns": ["!ServFail"]},
        {"domain": "adobe-login.com", "dns_a": ["!ServFail"], "dns_ns": ["a1.example.net"]},
        {"domain": "adobe-secure.com", "dns_a": []},
    ]

    assert generate_twisted.has_live_dns_records(results[1]) is True
    assert generate_twisted.has_live_dns_records(results[0]) is False
    assert generate_twisted.filter_dnstwist_results(results, target) == {"adobe-login.com"}


def _write_hardening_config(path: Path, targets: list) -> Path:
    path.write_text(
        json.dumps({"defaults": {"category": "brand_impersonation"}, "targets": targets}),
        encoding="utf-8",
    )
    return path


def _point_module_at(monkeypatch, hardening_dir: Path) -> None:
    monkeypatch.setattr(generate_twisted, "REPO_ROOT", hardening_dir.parent)
    monkeypatch.setattr(generate_twisted, "HARDENING_DIR", hardening_dir)
    monkeypatch.setattr(generate_twisted, "HARDENING_LISTS_DIR", hardening_dir / "lists")
    monkeypatch.setattr(generate_twisted, "HARDENING_CATEGORIES_DIR", hardening_dir / "categories")
    monkeypatch.setattr(generate_twisted, "HARDENING_README_PATH", hardening_dir / "README.md")
    monkeypatch.setattr(generate_twisted, "HARDENING_REPORT_PATH", hardening_dir / "report.json")


def test_main_refuses_to_publish_when_no_target_finds_live_domains(monkeypatch, tmp_path):
    hardening_dir = tmp_path / "hardening"
    published = hardening_dir / "categories" / "brand_impersonation.txt"
    published.parent.mkdir(parents=True)
    published.write_text("# old run\n\n0.0.0.0 previously-published.example\n", encoding="utf-8")
    published_list = hardening_dir / "lists" / "brand_impersonation" / "adobe.txt"
    published_list.parent.mkdir(parents=True)
    published_list.write_text("# old run\n\n0.0.0.0 previously-published.example\n", encoding="utf-8")

    _point_module_at(monkeypatch, hardening_dir)
    config = _write_hardening_config(
        tmp_path / "targets.json",
        [{"service_id": "adobe", "name": "Adobe", "seed_domains": ["adobe.com"]}],
    )

    def fake_execute_seed_jobs(targets, nameservers, thread_override, job_count):
        return {(0, 0): {"seed_domain": "adobe.com", "count": 0, "skipped": False, "domains": set(), "warning": None}}, []

    monkeypatch.setattr(generate_twisted, "execute_seed_jobs", fake_execute_seed_jobs)
    monkeypatch.setattr(sys, "argv", ["generate_twisted.py", "--config", str(config)])

    with pytest.raises(RuntimeError):
        generate_twisted.main()

    assert "previously-published.example" in published.read_text(encoding="utf-8")
    assert "previously-published.example" in published_list.read_text(encoding="utf-8")
    assert not (hardening_dir / "report.json").exists()


def test_main_keeps_published_list_for_empty_target_and_prunes_stale_files(monkeypatch, tmp_path):
    hardening_dir = tmp_path / "hardening"
    lists_dir = hardening_dir / "lists" / "brand_impersonation"
    lists_dir.mkdir(parents=True)
    (lists_dir / "paypal.txt").write_text("# old run\n\n0.0.0.0 paypa1.example\n", encoding="utf-8")
    (lists_dir / "retired.txt").write_text("# old run\n\n0.0.0.0 retired.example\n", encoding="utf-8")

    _point_module_at(monkeypatch, hardening_dir)
    config = _write_hardening_config(
        tmp_path / "targets.json",
        [
            {"service_id": "adobe", "name": "Adobe", "seed_domains": ["adobe.com"]},
            {"service_id": "paypal", "name": "PayPal", "seed_domains": ["paypal.com"]},
        ],
    )

    def fake_execute_seed_jobs(targets, nameservers, thread_override, job_count):
        return {
            (0, 0): {"seed_domain": "adobe.com", "count": 1, "skipped": False, "domains": {"ad0be.com"}, "warning": None},
            (1, 0): {"seed_domain": "paypal.com", "count": 0, "skipped": False, "domains": set(), "warning": None},
        }, []

    monkeypatch.setattr(generate_twisted, "execute_seed_jobs", fake_execute_seed_jobs)
    monkeypatch.setattr(sys, "argv", ["generate_twisted.py", "--config", str(config)])

    assert generate_twisted.main() == 0

    assert "ad0be.com" in (lists_dir / "adobe.txt").read_text(encoding="utf-8")
    assert "paypa1.example" in (lists_dir / "paypal.txt").read_text(encoding="utf-8")
    assert not (lists_dir / "retired.txt").exists()
    category = hardening_dir / "categories" / "brand_impersonation.txt"
    assert "ad0be.com" in category.read_text(encoding="utf-8")

    report = json.loads((hardening_dir / "report.json").read_text(encoding="utf-8"))
    published = {entry["service_id"]: entry["published"] for entry in report["targets"]}
    assert published == {"adobe": True, "paypal": False}
    assert any("paypal produced no live lookalike domains" in warning for warning in report["warnings"])


def test_main_does_not_prune_unselected_targets_on_partial_run(monkeypatch, tmp_path):
    hardening_dir = tmp_path / "hardening"
    lists_dir = hardening_dir / "lists" / "brand_impersonation"
    lists_dir.mkdir(parents=True)
    unrelated = lists_dir / "retired.txt"
    unrelated.write_text("# old run\n\n0.0.0.0 retired.example\n", encoding="utf-8")

    _point_module_at(monkeypatch, hardening_dir)
    config = _write_hardening_config(
        tmp_path / "targets.json",
        [
            {"service_id": "adobe", "name": "Adobe", "seed_domains": ["adobe.com"]},
            {"service_id": "paypal", "name": "PayPal", "seed_domains": ["paypal.com"]},
        ],
    )

    def fake_execute_seed_jobs(targets, nameservers, thread_override, job_count):
        assert [target["service_id"] for target in targets] == ["adobe"]
        return {(0, 0): {"seed_domain": "adobe.com", "count": 1, "skipped": False, "domains": {"ad0be.com"}, "warning": None}}, []

    monkeypatch.setattr(generate_twisted, "execute_seed_jobs", fake_execute_seed_jobs)
    monkeypatch.setattr(sys, "argv", ["generate_twisted.py", "--config", str(config), "--target", "adobe"])

    assert generate_twisted.main() == 0
    assert unrelated.exists()
    assert "ad0be.com" in (lists_dir / "adobe.txt").read_text(encoding="utf-8")


def test_require_build_resolver_rejects_a_filtering_resolver(monkeypatch):
    def fake_probe(nameservers, domain="doubleclick.net", timeout=5.0):
        return generate_twisted.build_resolver.ProbeResult(
            domain=domain,
            nameservers=nameservers,
            addresses=("0.0.0.0",),
            reason="doubleclick.net returned the sinkhole address 0.0.0.0: the resolver is filtering",
        )

    monkeypatch.setattr(generate_twisted.build_resolver, "probe", fake_probe)

    with pytest.raises(RuntimeError, match="filtering"):
        generate_twisted.require_build_resolver("127.0.0.53")


def test_require_build_resolver_accepts_real_answers(monkeypatch):
    def fake_probe(nameservers, domain="doubleclick.net", timeout=5.0):
        return generate_twisted.build_resolver.ProbeResult(
            domain=domain,
            nameservers=nameservers,
            addresses=("64.233.176.100",),
        )

    monkeypatch.setattr(generate_twisted.build_resolver, "probe", fake_probe)

    generate_twisted.require_build_resolver("127.0.0.1:5354")


def test_require_build_resolver_leaves_doh_urls_to_dnstwist(monkeypatch):
    def unexpected_probe(*args, **kwargs):  # pragma: no cover - must not be called
        raise AssertionError("DoH URLs cannot be probed with a plain DNS query")

    monkeypatch.setattr(generate_twisted.build_resolver, "probe", unexpected_probe)

    generate_twisted.require_build_resolver("https://dns.google/dns-query")
