from pathlib import Path
import sys

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_active_impersonation as active_impersonation  # noqa: E402


def test_limit_candidate_domains_prioritizes_most_similar_domains():
    domains = [
        "paypa1.com",
        "paypal-login.com",
        "completely-random-example.net",
    ]

    limited = active_impersonation.limit_candidate_domains(domains, ["paypal.com"], 2)

    assert "paypa1.com" in limited
    assert "paypal-login.com" in limited
    assert "completely-random-example.net" not in limited


def test_classify_domain_accepts_baseline_redirect_alias():
    baseline = active_impersonation.Fingerprint(
        domain="paypal.com",
        redirect_host="www.paypal.com",
        banner="nginx",
        issuer="DigiCert",
        scheme="https",
        title="PayPal",
        text_preview="Send payments worldwide",
        content_hash=active_impersonation.build_content_hash("Send payments worldwide"),
        reachable=True,
    )
    current = active_impersonation.Fingerprint(
        domain="paypa1-support.example",
        redirect_host="www.paypal.com",
        banner="nginx",
        issuer="DigiCert",
        scheme="https",
        title="PayPal",
        text_preview="Send payments worldwide",
        content_hash=active_impersonation.build_content_hash("Send payments worldwide"),
        http_status="200",
        reachable=True,
    )

    result = active_impersonation.classify_domain(current, baseline, "paypal", "PayPal")

    assert result.status == "HIGH_MATCH"
    assert result.score >= 8
    assert "redirects to baseline host www.paypal.com" in result.note


def test_partition_visible_results_filters_canonical_brand_redirects():
    redirect_only = active_impersonation.AuditResult(
        service_id="apple",
        target_name="Apple",
        domain="aple.com",
        status="HIGH_MATCH",
        score=11,
        matched_seed="apple.com",
        matched_redirect_host="www.apple.com",
        ip="1.2.3.4",
        issuer="Unknown",
        banner="Apple",
        scheme="https",
        http_status="200",
        redirect_host="www.apple.com",
        title_similarity="1.00",
        content_similarity="1.00",
        note="redirects to baseline host www.apple.com",
    )
    actionable = active_impersonation.AuditResult(
        service_id="apple",
        target_name="Apple",
        domain="apple-alert-login.example",
        status="HIGH_MATCH",
        score=8,
        matched_seed="apple.com",
        matched_redirect_host="www.apple.com",
        ip="5.6.7.8",
        issuer="Other",
        banner="nginx",
        scheme="https",
        http_status="200",
        redirect_host="apple-alert-login.example",
        title_similarity="0.90",
        content_similarity="0.88",
        note="content hash matches baseline",
    )

    visible, filtered = active_impersonation.partition_visible_results([redirect_only, actionable])

    assert visible == [actionable]
    assert filtered == [redirect_only]
    assert active_impersonation.select_blocklist_domains(visible) == ["apple-alert-login.example"]


def test_choose_best_result_prefers_highest_scoring_baseline():
    current = active_impersonation.Fingerprint(
        domain="login-microsoftsecure.example",
        redirect_host="login.microsoftonline.com",
        banner="Microsoft-IIS/10.0",
        issuer="Microsoft Azure RSA TLS Issuing CA 07",
        scheme="https",
        title="Sign in to your account",
        text_preview="Enter your password to continue",
        content_hash=active_impersonation.build_content_hash("Enter your password to continue"),
        http_status="200",
        reachable=True,
    )
    weak = active_impersonation.Fingerprint(
        domain="office.com",
        redirect_host="www.office.com",
        banner="nginx",
        issuer="Other CA",
        scheme="https",
        title="Office",
        text_preview="Collaborate",
        content_hash=active_impersonation.build_content_hash("Collaborate"),
        reachable=True,
    )
    strong = active_impersonation.Fingerprint(
        domain="microsoftonline.com",
        redirect_host="login.microsoftonline.com",
        banner="Microsoft-IIS/10.0",
        issuer="Microsoft Azure RSA TLS Issuing CA 07",
        scheme="https",
        title="Sign in to your account",
        text_preview="Enter your password to continue",
        content_hash=active_impersonation.build_content_hash("Enter your password to continue"),
        reachable=True,
    )

    result = active_impersonation.choose_best_result(
        current,
        [weak, strong],
        "microsoft",
        "Microsoft",
    )

    assert result.matched_seed == "microsoftonline.com"
    assert result.status == "HIGH_MATCH"


def test_read_hosts_domains_extracts_unique_hosts(tmp_path):
    path = tmp_path / "domains.txt"
    path.write_text(
        "# sample\n"
        "0.0.0.0 foo.example.com\n"
        "0.0.0.0 foo.example.com\n"
        "0.0.0.0 bar.example.com\n",
        encoding="utf-8",
    )

    assert active_impersonation.read_hosts_domains(path) == [
        "foo.example.com",
        "bar.example.com",
    ]


def test_get_baseline_fingerprint_retries_timeouts(monkeypatch):
    calls = []

    def fake_get_fingerprint(domain, connect_timeout, read_timeout, max_response_bytes):
        calls.append((domain, connect_timeout, read_timeout, max_response_bytes))
        if len(calls) == 1:
            return active_impersonation.Fingerprint(
                domain=domain,
                reachable=False,
                error="https probe failed: Read timed out",
            )
        return active_impersonation.Fingerprint(
            domain=domain,
            reachable=True,
            scheme="https",
            title="Baseline",
            text_preview="Baseline content",
        )

    monkeypatch.setattr(active_impersonation, "get_fingerprint", fake_get_fingerprint)

    result = active_impersonation.get_baseline_fingerprint("adobe.com", 3.0, 5.0, 1024)

    assert result.reachable is True
    assert calls == [
        ("adobe.com", 3.0, 5.0, 1024),
        ("adobe.com", 6.0, 10.0, 1024),
    ]


def test_response_encoding_never_touches_a_streamed_body():
    class StreamedResponse:
        encoding = None

        def __init__(self, content_type):
            self.headers = {"Content-Type": content_type}

        @property
        def apparent_encoding(self):  # pragma: no cover - must never be called
            raise AssertionError("apparent_encoding reads the consumed body")

    assert active_impersonation.response_encoding(StreamedResponse("application/octet-stream")) == "utf-8"
    assert active_impersonation.response_encoding(StreamedResponse("text/html; charset=ISO-8859-1")) == "ISO-8859-1"

    declared = StreamedResponse("text/html")
    declared.encoding = "utf-8"
    assert active_impersonation.response_encoding(declared) == "utf-8"


def test_request_url_decodes_a_body_without_a_declared_charset(monkeypatch):
    """A target sending a non-text Content-Type must not crash the probe."""

    class StreamedResponse:
        encoding = None
        headers = {"Content-Type": "application/octet-stream", "Server": "edge"}
        url = "https://example.test/"
        status_code = 200

        def iter_content(self, chunk_size=8192):
            yield b"<html><title>Baseline</title><body>ok</body></html>"

        def close(self):
            pass

    monkeypatch.setattr(
        active_impersonation.requests, "get", lambda *a, **k: StreamedResponse()
    )

    response, text = active_impersonation.request_url("example.test", "https", 3.0, 5.0, 4096)

    assert response.status_code == 200
    assert "Baseline" in text


def test_resolve_positive_float_prefers_env(monkeypatch):
    monkeypatch.setenv("ACTIVE_IMPERSONATION_READ_TIMEOUT", "9.5")

    assert active_impersonation.resolve_positive_float(
        None,
        "ACTIVE_IMPERSONATION_READ_TIMEOUT",
        active_impersonation.DEFAULT_READ_TIMEOUT,
    ) == 9.5


def test_audit_target_skips_when_no_baselines(monkeypatch):
    target = {
        "service_id": "servicenow",
        "name": "ServiceNow",
        "category": "brand_impersonation",
        "seed_domains": ["servicenow.com"],
    }

    monkeypatch.setattr(active_impersonation, "load_candidate_domains", lambda _: ["foo.example"])
    monkeypatch.setattr(
        active_impersonation,
        "build_baselines",
        lambda *args, **kwargs: ([], ["servicenow baseline failed"]),
    )

    target_summary, results, warnings_list = active_impersonation.audit_target(
        target,
        max_workers=4,
        connect_timeout=3.0,
        read_timeout=5.0,
        max_response_bytes=1024,
        max_domains_per_target=None,
    )

    assert results == []
    assert target_summary["audited_count"] == 0
    assert target_summary["status_counts"] == active_impersonation.empty_status_counts()
    assert "Skipped target because no reachable baselines were available." == target_summary["note"]
    assert any("no reachable baselines available" in warning for warning in warnings_list)


def test_write_blocklist_outputs_writes_aggregated_and_per_target_files(tmp_path):
    target_reports = [
        {
            "service_id": "apple",
            "name": "Apple",
            "blocklist_domains": ["apple-alert-login.example"],
        },
        {
            "service_id": "amazon",
            "name": "Amazon",
            "blocklist_domains": [],
        },
    ]

    outputs = active_impersonation.write_blocklist_outputs(
        tmp_path,
        "2026-04-24T20:22:20+00:00",
        target_reports,
    )

    assert outputs["count"] == 1
    assert outputs["targets"][0]["hosts_path"] == "lists/apple.txt"
    assert (tmp_path / "categories" / "active_impersonation.txt").exists()
    assert (tmp_path / "categories" / "active_impersonation.rpz").exists()
    assert (tmp_path / "lists" / "apple.txt").exists()
    assert (tmp_path / "lists" / "apple.rpz").exists()
    assert not (tmp_path / "lists" / "amazon.txt").exists()


def _fingerprint(domain, title, text, banner="nginx", issuer="DigiCert"):
    return active_impersonation.Fingerprint(
        domain=domain,
        redirect_host=domain,
        banner=banner,
        issuer=issuer,
        scheme="https",
        title=title,
        text_preview=text,
        content_hash=active_impersonation.build_content_hash(text),
        http_status="200",
        reachable=True,
    )


def test_classify_domain_promotion_threshold_boundary():
    """MEDIUM_MAX_SCORE stays in the review band and 6 crosses into promotion."""
    baseline = _fingerprint("brand.example", "Brand Account Sign In", "Welcome to the brand portal")
    # banner (+1) + issuer (+1) + title ratio 1.0 (+2) = 4, just below the promotion threshold.
    medium = _fingerprint("brand-login.example", "Brand Account Sign In", "unrelated parked page text")
    medium_result = active_impersonation.classify_domain(medium, baseline, "brand", "Brand")

    assert medium_result.score == active_impersonation.MEDIUM_MATCH_THRESHOLD + 1
    assert medium_result.status == "MEDIUM_MATCH"
    assert medium_result.status not in active_impersonation.ACTIONABLE_BLOCKLIST_STATUSES
    assert medium_result.status in active_impersonation.REVIEW_QUEUE_STATUSES

    # A near-identical body adds content similarity (+2) and reaches exactly the promotion threshold.
    high = _fingerprint(
        "brand-account.example",
        "Brand Account Sign In",
        "alpha beta gamma delta epsilon zeta eta theta sigma tau upsilon phi",
    )
    high_baseline = _fingerprint(
        "brand.example",
        "Brand Account Sign In",
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu",
    )
    high_result = active_impersonation.classify_domain(high, high_baseline, "brand", "Brand")

    assert high_result.score == active_impersonation.HIGH_MATCH_THRESHOLD
    assert high_result.status == "HIGH_MATCH"
    assert high_result.status in active_impersonation.ACTIONABLE_BLOCKLIST_STATUSES


def test_build_promotion_summary_reports_explicit_no_promotions_status():
    summary = active_impersonation.build_promotion_summary(
        {"HIGH_MATCH": 0, "MEDIUM_MATCH": 10},
        visible_count=5279,
        blocklist_count=0,
        review_queue_count=10,
    )

    assert summary["status"] == active_impersonation.PROMOTION_STATUS_NONE
    assert summary["entries"] == 0
    assert summary["review_queue_entries"] == 10
    assert "No promotions this cycle" in summary["message"]
    assert "MEDIUM_MATCH" in summary["message"]
    assert summary["rule"] == active_impersonation.PROMOTION_RULE


def test_build_promotion_summary_promoted_and_empty_run():
    promoted = active_impersonation.build_promotion_summary(
        {"HIGH_MATCH": 2, "MEDIUM_MATCH": 1},
        visible_count=40,
        blocklist_count=2,
        review_queue_count=3,
    )
    assert promoted["status"] == active_impersonation.PROMOTION_STATUS_PROMOTED
    assert "Promoted 2" in promoted["message"]

    no_visible = active_impersonation.build_promotion_summary(
        {"HIGH_MATCH": 0, "MEDIUM_MATCH": 0},
        visible_count=0,
        blocklist_count=0,
        review_queue_count=0,
    )
    assert no_visible["status"] == active_impersonation.PROMOTION_STATUS_NO_VISIBLE
    assert "no visible (non-canonical) findings" in no_visible["message"]


def test_write_blocklist_outputs_records_review_queue_and_empty_note(tmp_path):
    empty_outputs = active_impersonation.write_blocklist_outputs(
        tmp_path,
        "2026-10-11T11:45:57+00:00",
        [{"service_id": "apple", "name": "Apple", "blocklist_domains": [], "review_queue_domains": []}],
        empty_note="No promotions this cycle: nothing reached HIGH_MATCH.",
    )

    assert empty_outputs["count"] == 0
    assert empty_outputs["review_queue"]["count"] == 0
    category_text = (tmp_path / "categories" / "active_impersonation.txt").read_text(encoding="utf-8")
    assert "# Entries: 0" in category_text
    assert "No promotions this cycle: nothing reached HIGH_MATCH." in category_text
    review_text = (tmp_path / "review_queue" / "review_candidates.txt").read_text(encoding="utf-8")
    assert "# Entries: 0" in review_text
    assert "No review candidates this cycle" in review_text

    queued_outputs = active_impersonation.write_blocklist_outputs(
        tmp_path,
        "2026-10-11T11:45:57+00:00",
        [
            {
                "service_id": "google",
                "name": "Google",
                "blocklist_domains": [],
                "review_queue_domains": ["xn--gogle-1ta.com"],
            }
        ],
        empty_note="No promotions this cycle: nothing reached HIGH_MATCH.",
    )

    assert queued_outputs["review_queue"]["count"] == 1
    review_text = (tmp_path / "review_queue" / "review_candidates.txt").read_text(encoding="utf-8")
    assert "0.0.0.0 xn--gogle-1ta.com" in review_text
    review_rpz = (tmp_path / "review_queue" / "review_candidates.rpz").read_text(encoding="utf-8")
    assert "xn--gogle-1ta.com CNAME ." in review_rpz


def test_finalize_report_marks_no_promotions_cycle(tmp_path):
    medium = active_impersonation.AuditResult(
        service_id="google",
        target_name="Google",
        domain="xn--gogle-1ta.com",
        status="MEDIUM_MATCH",
        score=3,
        matched_seed="google.com",
        matched_redirect_host="www.google.com",
        ip="216.198.79.1",
        issuer="Unknown",
        banner="Vercel",
        scheme="https",
        http_status="200",
        redirect_host="xn--gogle-1ta.com",
        title_similarity="1.00",
        content_similarity="0.09",
    )
    report = active_impersonation.finalize_report(
        tmp_path,
        [
            {
                "service_id": "google",
                "name": "Google",
                "category": "brand_impersonation",
                "seed_domains": ["google.com"],
                "candidate_count": 1,
                "audited_count": 1,
                "visible_count": 1,
                "filtered_redirect_count": 0,
                "blocklist_count": 0,
                "blocklist_domains": [],
                "review_queue_count": 1,
                "review_queue_domains": ["xn--gogle-1ta.com"],
                "status_counts": {"HIGH_MATCH": 0, "MEDIUM_MATCH": 1, "LOW_MATCH": 0, "INCONCLUSIVE": 0, "OFFLINE": 0, "ERROR": 0},
                "baselines": [],
                "results": [active_impersonation.asdict(medium)],
            }
        ],
        [medium],
        "2026-10-11T11:45:57+00:00",
        {"max_workers": 10, "target_jobs": 2, "connect_timeout": 3.0, "read_timeout": 5.0,
         "max_response_bytes": 262144, "max_domains_per_target": None, "selected_targets": []},
        [],
    )

    assert report["summary"]["promotion_status"] == active_impersonation.PROMOTION_STATUS_NONE
    assert report["summary"]["blocklist_entries"] == 0
    assert report["summary"]["review_queue_entries"] == 1
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "## Promotion Rule" in readme
    assert "No promotions this cycle" in readme
    assert "xn--gogle-1ta.com" in (tmp_path / "review_queue" / "review_candidates.txt").read_text(encoding="utf-8")


def test_resolve_nameservers_prefers_cli_then_active_env_then_dnstwist(monkeypatch):
    monkeypatch.delenv("ACTIVE_IMPERSONATION_NAMESERVERS", raising=False)
    monkeypatch.delenv("DNSTWIST_NAMESERVERS", raising=False)
    assert active_impersonation.resolve_nameservers(None) is None

    monkeypatch.setenv("DNSTWIST_NAMESERVERS", "172.30.53.53")
    assert active_impersonation.resolve_nameservers(None) == "172.30.53.53"

    monkeypatch.setenv("ACTIVE_IMPERSONATION_NAMESERVERS", "127.0.0.1:5354")
    assert active_impersonation.resolve_nameservers(None) == "127.0.0.1:5354"
    assert active_impersonation.resolve_nameservers("10.0.0.1") == "10.0.0.1"


def test_build_resolution_scope_refuses_a_filtering_resolver(monkeypatch):
    def fake_probe(nameservers, domain="doubleclick.net", timeout=5.0):
        return active_impersonation.build_resolver.ProbeResult(
            domain=domain,
            nameservers=nameservers,
            addresses=("0.0.0.0",),
            reason="doubleclick.net returned the sinkhole address 0.0.0.0: the resolver is filtering",
        )

    monkeypatch.setattr(active_impersonation.build_resolver, "probe", fake_probe)

    with pytest.raises(active_impersonation.build_resolver.ResolverFilteringError, match="filtering"):
        active_impersonation.build_resolution_scope("127.0.0.53")


def test_build_resolution_scope_installs_the_configured_resolver(monkeypatch):
    monkeypatch.setenv("ACTIVE_IMPERSONATION_NAMESERVERS", "127.0.0.1:5354")

    def fake_probe(nameservers, domain="doubleclick.net", timeout=5.0):
        return active_impersonation.build_resolver.ProbeResult(
            domain=domain,
            nameservers=nameservers,
            addresses=("64.233.176.100",),
        )

    installed = []

    class FakeScope:
        def __enter__(self):
            installed.append("enter")

        def __exit__(self, *exc_info):
            installed.append("exit")
            return False

    monkeypatch.setattr(active_impersonation.build_resolver, "probe", fake_probe)
    monkeypatch.setattr(
        active_impersonation.build_resolver,
        "nameserver_resolution",
        lambda nameservers: FakeScope(),
    )

    nameservers, scope = active_impersonation.build_resolution_scope(None)
    assert nameservers == "127.0.0.1:5354"
    with scope:
        pass
    assert installed == ["enter", "exit"]


def test_build_resolution_scope_without_nameservers_is_a_noop(monkeypatch):
    monkeypatch.delenv("ACTIVE_IMPERSONATION_NAMESERVERS", raising=False)
    monkeypatch.delenv("DNSTWIST_NAMESERVERS", raising=False)

    nameservers, scope = active_impersonation.build_resolution_scope(None)
    assert nameservers is None
    with scope:
        pass
