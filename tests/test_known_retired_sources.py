"""The retention alarm must be able to tell a retirement from an outage.

``--retained-max-days`` fails the daily monitor when a feed has been serving its
last good bytes for longer than the limit. That is the right question, but two
different things produce the same answer: a source that broke this morning (the
gate should shout) and a source whose endpoint now returns ``410 Gone`` and will
never serve again (the gate should say so once and stay green, because a monitor
that is red every day for something no code can fix is a monitor nobody reads).

These cases pin both halves, and the register's own failure modes: a register
that cannot be read must fail the build rather than exempt everything, an entry
only covers the exact URL it names, and an entry that no longer matches anything
is reported so the register does not rot into a blanket mute.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_freshness  # noqa: E402

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)

ABUSE_URL = "https://threatfox.abuse.ch/export/json/domains/recent/"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
FRESH_URL = "https://example.invalid/blocklist.txt"


def inventory(tmp_path: Path, rows) -> Path:
    path = tmp_path / "feed_inventory.json"
    path.write_text(json.dumps({"feeds": rows}), encoding="utf-8")
    return path


def retained_row(path: str, url: str, since: str = "2026-10-21 07:24:52 UTC"):
    return {
        "path": path,
        "status": "retained",
        "retained_since": since,
        "retained_reason": f"410 Client Error: Gone for url: {url}",
        "source_urls": [url],
    }


def register(tmp_path: Path, entries) -> Path:
    path = tmp_path / "known_retired.json"
    path.write_text(json.dumps({"sources": entries}), encoding="utf-8")
    return path


ABUSE_ENTRY = {
    "url": ABUSE_URL,
    "provider": "abuse.ch",
    "reason": "410 Client Error: Gone",
    "tracked": "#55, #6",
}


def test_a_registered_retirement_passes_and_names_the_tracking_issue(tmp_path):
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    ok, messages = check_freshness.retained_rows(
        inv, 30, NOW, known_retired={ABUSE_URL: ABUSE_ENTRY}
    )
    assert ok is True
    text = "\n".join(messages)
    assert "retired" in text
    assert "abuse.ch" in text
    assert "#55, #6" in text


def test_the_same_row_fails_without_the_register(tmp_path):
    """The exemption is what makes it pass; the row itself is unchanged."""
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    ok, messages = check_freshness.retained_rows(inv, 30, NOW)
    assert ok is False
    assert "retained for" in "\n".join(messages)


def test_an_unregistered_retention_still_fails_alongside_a_registered_one(tmp_path):
    inv = inventory(
        tmp_path,
        [
            retained_row("services/lists/malware/threatfox.txt", ABUSE_URL),
            retained_row("services/lists/malware/newthing.txt", FRESH_URL),
        ],
    )
    ok, messages = check_freshness.retained_rows(
        inv, 30, NOW, known_retired={ABUSE_URL: ABUSE_ENTRY}
    )
    assert ok is False
    text = "\n".join(messages)
    assert "newthing.txt: retained for" in text, "the new outage must be the thing that fails"
    assert "threatfox.txt: retired" in text


def test_the_entry_covers_only_the_url_it_names(tmp_path):
    """A near-miss URL is a different source and must not inherit the exemption."""
    inv = inventory(
        tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL + "?since=1")]
    )
    ok, _ = check_freshness.retained_rows(inv, 30, NOW, known_retired={ABUSE_URL: ABUSE_ENTRY})
    assert ok is False


def test_a_registered_url_that_starts_failing_differently_is_not_exempted(tmp_path):
    """The register records *why* the source is gone, not just which URL it was."""
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    row = json.loads(inv.read_text())["feeds"][0]
    row["retained_reason"] = "Timeout while fetching for url: " + ABUSE_URL
    inv.write_text(json.dumps({"feeds": [row]}), encoding="utf-8")

    ok, messages = check_freshness.retained_rows(
        inv, 30, NOW, known_retired={ABUSE_URL: ABUSE_ENTRY}
    )
    text = "\n".join(messages)
    assert ok is False
    assert "registered as retired for '410 Client Error: Gone'" in text
    assert "no longer describes this failure" in text
    assert "retired —" not in text


def test_a_register_entry_that_matches_nothing_is_reported(tmp_path):
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    ok, messages = check_freshness.retained_rows(
        inv, 30, NOW, known_retired={ABUSE_URL: ABUSE_ENTRY, URLHAUS_URL: ABUSE_ENTRY}
    )
    assert ok is True, "a stale register entry is a warning, not a failure"
    warnings = [m for m in messages if m.startswith("warning:")]
    assert len(warnings) == 1
    assert URLHAUS_URL in warnings[0]
    assert "can be shortened" in warnings[0]


def test_an_unreadable_register_fails_closed(tmp_path):
    broken = tmp_path / "known_retired.json"
    broken.write_text("{ this is not json", encoding="utf-8")
    loaded, error = check_freshness.load_known_retired(broken)
    assert loaded == {}
    assert error and "cannot read" in error


def test_a_register_without_a_sources_list_is_a_config_error(tmp_path):
    wrong = tmp_path / "known_retired.json"
    wrong.write_text(json.dumps({"exemptions": []}), encoding="utf-8")
    loaded, error = check_freshness.load_known_retired(wrong)
    assert loaded == {}
    assert error and "no 'sources' list" in error


def test_an_entry_without_a_reason_is_a_config_error(tmp_path):
    """Without a reason the entry cannot tell a retirement from a new failure."""
    wrong = register(tmp_path, [{"url": ABUSE_URL, "provider": "abuse.ch", "tracked": "#55"}])
    loaded, error = check_freshness.load_known_retired(wrong)
    assert loaded == {}
    assert error and "missing reason" in error


def test_an_entry_without_a_url_is_a_config_error(tmp_path):
    wrong = register(tmp_path, [{"provider": "abuse.ch"}])
    loaded, error = check_freshness.load_known_retired(wrong)
    assert loaded == {}
    assert error and "needs a 'url'" in error


def test_a_missing_register_exempts_nothing_and_is_not_an_error(tmp_path):
    loaded, error = check_freshness.load_known_retired(tmp_path / "absent.json")
    assert loaded == {}
    assert error is None


def test_the_shipped_register_names_the_feeds_that_are_actually_retired():
    """The committed register has to match the committed inventory, not prose."""
    root = Path(__file__).resolve().parents[1]
    register_path = root / check_freshness.KNOWN_RETIRED_PATH
    loaded, error = check_freshness.load_known_retired(register_path)
    assert error is None
    assert loaded, "the shipped register is empty, so the monitor will go red again"

    inventory_path = root / check_freshness.INVENTORY_PATH
    if not inventory_path.exists():  # pragma: no cover - always shipped
        pytest.skip("no committed inventory to compare against")
    data = json.loads(inventory_path.read_text(encoding="utf-8"))
    retained_urls = {
        url
        for row in data.get("feeds", [])
        if isinstance(row, dict) and row.get("status") == "retained"
        for url in (row.get("source_urls") or [])
    }
    assert retained_urls, "the inventory has no retained feeds; this case is vacuous"
    unmatched = sorted(retained_urls - set(loaded))
    assert unmatched == [], (
        "these retained sources are not in the known-retired register, so the "
        f"monitor will fail on them: {unmatched}"
    )


def test_the_cli_reads_the_register_and_exits_zero(tmp_path, monkeypatch, capsys):
    """The gate the workflow runs, end to end, on a synthetic retired feed."""
    monkeypatch.setattr(
        check_freshness, "check_paths", lambda *a, **k: (True, ["tree: fine"])
    )
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    reg = register(tmp_path, [ABUSE_ENTRY])
    summary = tmp_path / "summary.md"

    code = check_freshness.main(
        [
            "--max-age-days", "3",
            "--retained-max-days", "30",
            "--inventory", str(inv),
            "--known-retired", str(reg),
            "--now", "2026-12-13T12:00:00+00:00",
            "--output", str(summary),
        ]
    )

    text = summary.read_text(encoding="utf-8")
    assert code == 0
    assert "retired" in text
    assert "#55, #6" in text
    assert "registered as retired" in capsys.readouterr().out


def test_the_cli_refuses_to_run_on_a_broken_register(tmp_path, monkeypatch):
    monkeypatch.setattr(
        check_freshness, "check_paths", lambda *a, **k: (True, ["tree: fine"])
    )
    inv = inventory(tmp_path, [retained_row("services/lists/malware/threatfox.txt", ABUSE_URL)])
    broken = tmp_path / "known_retired.json"
    broken.write_text("{ nope", encoding="utf-8")

    code = check_freshness.main(
        [
            "--max-age-days", "3",
            "--retained-max-days", "30",
            "--inventory", str(inv),
            "--known-retired", str(broken),
            "--now", "2026-12-13T12:00:00+00:00",
        ]
    )
    assert code == 2, "a broken exemption list must stop the run, not exempt everything"


class TestAuthKeyFailureUrlsAreRegistered:
    """#175: while ABUSECH_AUTH_KEY is misconfigured (#167), the retained
    threatfox/urlhaus feeds are recorded at their auth-key failure URLs, and
    the shipped register must name them or the publisher's own gate fails the
    whole publish (observed on the 2026-12-23T08:36Z Update run)."""

    def test_register_names_the_threatfox_api_failure_url(self, monkeypatch):
        import generator

        monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
        loaded, error = check_freshness.load_known_retired(
            REPO_ROOT / check_freshness.KNOWN_RETIRED_PATH
        )
        assert error is None
        assert generator.THREATFOX_API_URL in loaded

    def test_register_names_the_canonical_urlhaus_failure_url(self):
        import generator

        loaded, error = check_freshness.load_known_retired(
            REPO_ROOT / check_freshness.KNOWN_RETIRED_PATH
        )
        assert error is None
        canonical = generator.URLHAUS_EXPORT_URL_TEMPLATE.format(
            auth_key=generator.REDACTED
        )
        assert canonical in loaded

    def test_the_temporary_entries_track_167(self):
        loaded = check_freshness.load_known_retired(
            REPO_ROOT / check_freshness.KNOWN_RETIRED_PATH
        )[0]
        for url in (
            "https://threatfox-api.abuse.ch/api/v1/",
            "https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv",
        ):
            entry = loaded[url]
            assert "#167" in entry["tracked"], f"{url} must name the misconfigured-secret issue"
            assert "#55" in entry["tracked"] and "#6" in entry["tracked"]


class TestAuthKeyRetainedRowsPassTheShippedRegister:
    """#175/#176: the exemption itself, not just URL membership. While the
    runner's ABUSECH_AUTH_KEY is missing or invalid (#167), a live run records
    threatfox/urlhaus retained at their auth-key failure URLs with HTTP-error
    reasons; the shipped register must pass the daily retained gate on those
    rows (the 2026-12-23T08:36Z Update failed exactly here)."""

    def authkey_row(self, path: str, url: str, reason: str) -> dict:
        return {
            "path": path,
            "status": "retained",
            "retained_since": "2026-10-21 07:24:52 UTC",
            "retained_reason": reason,
            "source_urls": [url],
        }

    def test_shipped_register_passes_the_retained_gate(self, tmp_path):
        loaded, error = check_freshness.load_known_retired(
            REPO_ROOT / check_freshness.KNOWN_RETIRED_PATH
        )
        assert error is None
        rows = [
            self.authkey_row(
                "services/lists/malware/threatfox.txt",
                "https://threatfox-api.abuse.ch/api/v1/",
                "403 Client Error: Forbidden for url: "
                "https://threatfox-api.abuse.ch/api/v1/",
            ),
            self.authkey_row(
                "services/lists/malware/urlhaus.txt",
                "https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv",
                "404 Client Error: Not Found for url: "
                "https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv",
            ),
        ]
        inv = inventory(tmp_path, rows)
        ok, messages = check_freshness.retained_rows(
            inv, 30, NOW, known_retired=loaded
        )
        assert ok, f"the shipped register must pass a #167-style retention: {messages}"

    def test_a_changed_failure_mode_still_fails(self, tmp_path):
        loaded, error = check_freshness.load_known_retired(
            REPO_ROOT / check_freshness.KNOWN_RETIRED_PATH
        )
        assert error is None
        rows = [
            self.authkey_row(
                "services/lists/malware/threatfox.txt",
                "https://threatfox-api.abuse.ch/api/v1/",
                "503 Service Unavailable",  # a new event on the same URL
            )
        ]
        inv = inventory(tmp_path, rows)
        ok, messages = check_freshness.retained_rows(
            inv, 30, NOW, known_retired=loaded
        )
        assert not ok, "a different failure mode on the same URL must not inherit the exemption"
