"""Offline, synthetic tests for abuse.ch failure-URL redaction (#173).

Two defects, both observed on the 2026-12-23T01:50Z publisher run:

1. A requests exception quotes the URL it failed on, so the Auth-Key embedded
   in the URLhaus export path arrived percent-encoded and the plain substring
   redaction missed it — the key reached the printed summary and the committed
   quality report.
2. The feed-status page did not name the failure URLs the auth-key code
   records, so ``test_every_unavailable_source_is_documented`` failed the whole
   publisher run even though the build itself was healthy.
"""

import os
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator
from generator import (
    ABUSECH_AUTH_KEY_ENV,
    REDACTED,
    THREATFOX_API_URL,
    URLHAUS_EXPORT_URL_TEMPLATE,
    attribute_source_failure,
    record_source_failure,
    register_secret,
    redact_secrets,
    scrub_urlhaus_export_path,
)


FAKE_KEY = "synthetic key with spaces and !bangs"


@pytest.fixture(autouse=True)
def _clean_secrets_and_failures(monkeypatch):
    monkeypatch.setattr(generator, "_SECRET_VALUES", set())
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    yield


def _canonical_urlhaus_url():
    return URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=REDACTED)


class TestSecretRegistrationEncodings:
    def test_percent_encoded_form_is_registered(self):
        register_secret(FAKE_KEY)
        assert FAKE_KEY in generator._SECRET_VALUES
        assert quote(FAKE_KEY) in generator._SECRET_VALUES

    def test_redaction_catches_percent_encoded_secret(self):
        register_secret(FAKE_KEY)
        reason = f"404 Client Error: Not Found for url: {quote(FAKE_KEY)}"
        assert FAKE_KEY not in redact_secrets(reason)
        assert quote(FAKE_KEY) not in redact_secrets(reason)
        assert REDACTED in redact_secrets(reason)


class TestUrlhausExportPathScrub:
    def test_unregistered_key_is_still_scrubbed(self):
        # No secret registered at all: the template rewrite is structural.
        url = URLHAUS_EXPORT_URL_TEMPLATE.format(
            auth_key="some-unregistered-secret-value"
        )
        scrubbed = scrub_urlhaus_export_path(url)
        assert scrubbed == _canonical_urlhaus_url()
        assert "some-unregistered-secret-value" not in scrubbed

    def test_percent_encoded_path_is_scrubbed(self):
        url = "https://urlhaus-api.abuse.ch/v2/files/exports/{}%20key/recent.csv".format(
            quote("synthetic")
        )
        assert scrub_urlhaus_export_path(url) == _canonical_urlhaus_url()

    def test_reason_string_is_scrubbed_too(self):
        reason = (
            "404 Client Error: Not Found for url: "
            "https://urlhaus-api.abuse.ch/v2/files/exports/leaked-key/recent.csv"
        )
        scrubbed = scrub_urlhaus_export_path(reason)
        assert "leaked-key" not in scrubbed
        assert _canonical_urlhaus_url() in scrubbed

    def test_non_urlhaus_urls_are_untouched(self):
        url = "https://example.com/v2/files/exports/keep/recent.csv"
        assert scrub_urlhaus_export_path(url) == url


class TestRecordedFailureCanonicalisation:
    def test_recorded_urlhaus_failure_url_is_canonical(self):
        register_secret(FAKE_KEY)
        url = URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=FAKE_KEY)
        # The fetch layer records the raw URL and the exception text, which
        # quotes the URL (and therefore the key) percent-encoded.
        reason = f"404 Client Error: Not Found for url: {quote(url, safe=':/')}"
        record_source_failure(url, reason, service="urlhaus")
        entry = generator.SOURCE_FAILURES[0]
        assert entry["url"] == _canonical_urlhaus_url()
        assert FAKE_KEY not in entry["reason"]
        assert quote(FAKE_KEY) not in entry["reason"]

    def test_attribute_source_failure_matches_scrubbed_entry(self):
        register_secret(FAKE_KEY)
        raw_url = URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=FAKE_KEY)
        record_source_failure(raw_url, "boom")
        attribute_source_failure(raw_url, "urlhaus")
        entry = generator.SOURCE_FAILURES[0]
        assert entry["service"] == "urlhaus"
        assert entry["url"] == _canonical_urlhaus_url()
        assert len(generator.SOURCE_FAILURES) == 1


class TestFeedStatusDocNamesCurrentFailureUrls:
    """Pin the page against doc rot: the URLs the code records on failure must
    be named even when no live outage exists (the 01:50Z run failed only on
    this)."""

    def test_doc_names_threatfox_api_url(self):
        doc = ( generator.REPO_ROOT / "FEED_STATUS.md").read_text()
        assert THREATFOX_API_URL in doc

    def test_doc_names_canonical_urlhaus_failure_url(self):
        doc = ( generator.REPO_ROOT / "FEED_STATUS.md").read_text()
        assert _canonical_urlhaus_url() in doc

    def test_doc_names_missing_key_reason(self):
        doc = ( generator.REPO_ROOT / "FEED_STATUS.md").read_text()
        assert f"{ABUSECH_AUTH_KEY_ENV} is not set" in doc or "ABUSECH_AUTH_KEY" in doc


def test_no_real_env_key_registered_in_tests(monkeypatch):
    # Guard the fixture hygiene: a real developer key in the environment must
    # not leak into these synthetic assertions.
    monkeypatch.delenv(ABUSECH_AUTH_KEY_ENV, raising=False)
    assert os.environ.get(ABUSECH_AUTH_KEY_ENV) is None


class TestSlashBearingKeySegments:
    """The 2026-12-23T08:36Z run: the misconfigured key's value contained
    slashes ('... nextgridit-team/DNS_Blocking'), so a segment pattern that
    stops at '/' never matched and the reason string kept the key. The segment
    match must be non-greedy up to the closing /recent.csv."""

    def test_reason_with_slash_bearing_key_is_scrubbed(self):
        reason = (
            "404 Client Error: Not Found for url: "
            "https://urlhaus-api.abuse.ch/v2/files/exports/"
            "!%20gh%20secret%20set%20ABUSECH_AUTH_KEY%20-R%20"
            "nextgridit-team/DNS_Blocking/recent.csv"
        )
        scrubbed = redact_secrets(reason)
        assert "gh%20secret" not in scrubbed
        assert "DNS_Blocking/recent.csv" not in scrubbed
        assert (
            "urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv" in scrubbed
        )

    def test_recorded_failure_reason_is_canonical_with_slash_bearing_key(self):
        key = "! gh secret set ABUSECH_AUTH_KEY -R nextgridit-team/DNS_Blocking"
        register_secret(key)
        url = URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=key)
        live_reason = f"404 Client Error: Not Found for url: {quote(url, safe=':/')}"
        record_source_failure(url, live_reason, service="urlhaus")
        entry = generator.SOURCE_FAILURES[0]
        assert entry["reason"] == (
            "404 Client Error: Not Found for url: "
            "https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv"
        )
