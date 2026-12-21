"""abuse.ch feeds: authenticated fetch, and the Auth-Key never leaves the process.

URLhaus puts the key in the export URL path, and a request exception quotes the
URL it failed on. The failure record, the published `Source:` header and the log
all reach places a subscriber (or the public repo) can read.
"""

from collections import defaultdict
from pathlib import Path
import logging
import sys

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

KEY = "abcdef0123456789abcdef0123456789abcdef0123456789"


@pytest.fixture(autouse=True)
def isolated_state(monkeypatch):
    monkeypatch.setattr(generator, "_SECRET_VALUES", set())
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    monkeypatch.delenv(generator.ABUSECH_AUTH_KEY_ENV, raising=False)


def http_error(url: str, status: int) -> requests.exceptions.HTTPError:
    response = requests.Response()
    response.status_code = status
    response.url = url
    return requests.exceptions.HTTPError(f"{status} Client Error: Gone for url: {url}", response=response)


def test_missing_key_reads_as_unset():
    assert generator.get_abusech_auth_key() is None


def test_key_is_read_from_env_and_registered(monkeypatch):
    monkeypatch.setenv(generator.ABUSECH_AUTH_KEY_ENV, f"  {KEY}\n")
    assert generator.get_abusech_auth_key() == KEY
    assert generator.redact_secrets(f"x/{KEY}/y") == "x/REDACTED/y"


def test_failed_urlhaus_fetch_records_no_key(monkeypatch, caplog):
    monkeypatch.setenv(generator.ABUSECH_AUTH_KEY_ENV, KEY)
    key = generator.get_abusech_auth_key()
    url = generator.URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=key)

    def fake_get(url, timeout=None):  # noqa: ARG001
        raise http_error(url, 410)

    monkeypatch.setattr(generator.requests, "get", fake_get)
    with caplog.at_level(logging.DEBUG):
        assert generator.fetch_text(url) is None
    generator.tag_source_failure(url, "urlhaus")

    [entry] = generator.SOURCE_FAILURES
    assert KEY not in entry["url"] and KEY not in entry["reason"]
    assert "/exports/REDACTED/recent.csv" in entry["url"]
    assert entry["service"] == "urlhaus"
    # caplog captures before handler filters run, so check the formatted output
    # the way the real handler sees it.
    handler_filter = generator._RedactSecretsFilter()
    for record in caplog.records:
        handler_filter.filter(record)
        assert KEY not in record.getMessage()


def test_source_header_url_is_redacted(monkeypatch):
    generator.register_secret(KEY)
    services = defaultdict(generator.make_service_record)
    services["urlhaus"]["group"] = "malware"
    generator.record_source_url(
        services, "urlhaus", generator.URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=KEY)
    )
    assert services["urlhaus"]["source_urls"] == {
        "https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv"
    }


def test_threatfox_sends_key_as_header_not_in_url(monkeypatch):
    seen = {}

    def fake_post(url, json=None, headers=None, timeout=None):  # noqa: ARG001
        seen.update(url=url, json=json, headers=headers)
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"query_status": "ok", "data": []}'
        return response

    monkeypatch.setattr(generator.requests, "post", fake_post)
    generator.fetch_with_retry(
        generator.THREATFOX_API_URL,
        is_json=True,
        headers={"Auth-Key": KEY},
        json_body={"query": "get_iocs", "days": generator.THREATFOX_API_DAYS},
    )
    assert KEY not in seen["url"]
    assert seen["headers"] == {"Auth-Key": KEY}
    assert seen["json"] == {"query": "get_iocs", "days": 7}


def test_threatfox_api_response_keeps_confident_domains_only():
    payload = {
        "query_status": "ok",
        "data": [
            {"ioc": "evil.example", "ioc_type": "domain", "confidence_level": 75},
            {"ioc": "Shaky.Example.", "ioc_type": "domain", "confidence_level": 50},
            {"ioc": "unsure.example", "ioc_type": "domain", "confidence_level": 25},
            {"ioc": "1.2.3.4:443", "ioc_type": "ip:port", "confidence_level": 100},
            {"ioc": "http://url.example/x", "ioc_type": "url", "confidence_level": 100},
            "not-a-dict",
        ],
    }
    assert generator.extract_domains_from_threatfox(payload) == {"evil.example", "shaky.example"}


@pytest.mark.parametrize("status", ["no_result", "unknown_auth_key", "illegal_days"])
def test_threatfox_non_ok_status_yields_nothing(status):
    assert generator.extract_domains_from_threatfox({"query_status": status, "data": []}) == set()


def test_threatfox_legacy_export_shape_still_parses():
    payload = {"1": [{"ioc_value": "old.example", "ioc_type": "domain", "confidence_level": 100}]}
    assert generator.extract_domains_from_threatfox(payload) == {"old.example"}


def test_urlhaus_recent_csv_parses():
    csv_text = (
        "################################################################\n"
        "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)       #\n"
        "################################################################\n"
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '"1","2026-12-20 10:00:00","http://bad-host.example/payload.exe","online",'
        '"2026-12-20 10:00:00","malware_download","exe","https://urlhaus.abuse.ch/url/1/","x"\n'
    )
    assert generator.extract_domains_from_urlhaus(csv_text) == {"bad-host.example"}
