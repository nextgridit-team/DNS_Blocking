"""The generator's run report feeds the CI job summary and the failure issue."""

import json
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402


def profile(rows):
    return {"services": {"service_stats": rows}, "security": {"service_stats": rows[:1]}}


def test_summary_records_entries_per_source_across_profiles():
    payload = generator.build_run_summary(
        profile(
            [
                {"service": "adguard", "group": "social_network", "domains": 1200},
                {"service": "threatfox", "group": "malware", "domains": 900},
            ]
        )
    )

    assert payload["status"] == "ok"
    rows = {row["service"]: row for row in payload["sources"]}
    assert rows["adguard"]["status"] == "ok"
    assert rows["adguard"]["entries"] == 1200
    assert rows["threatfox"]["entries"] == 900
    assert payload["generated_at"].endswith(" UTC")


def test_failed_and_skipped_sources_are_distinguishable():
    payload = generator.build_run_summary(
        profile([{"service": "adguard", "group": "social_network", "domains": 10}]),
        failures=[
            {"service": "threatfox", "url": "https://threatfox.example/x", "reason": "410 Client Error"},
            {"service": "stevenblack_adult", "url": "stevenblack_adult",
             "reason": "parsed 3 entries, below min_entries 500"},
        ],
        skipped=["stevenblack_adult"],
        status="failed",
        error="1 required source(s) could not be read",
    )

    rows = {row["service"]: row for row in payload["sources"]}
    assert payload["status"] == "failed"
    assert payload["error"].startswith("1 required source")
    assert rows["threatfox"]["status"] == "failed"
    assert rows["threatfox"]["reason"] == "410 Client Error"
    assert rows["stevenblack_adult"]["status"] == "skipped"


def test_write_run_summary_honours_the_environment(tmp_path, monkeypatch):
    destination = tmp_path / "run-summary.json"
    monkeypatch.setenv("DNSB_RUN_SUMMARY", str(destination))

    generator.write_run_summary(generator.build_run_summary())

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["sources"] == []


def test_write_run_summary_is_a_noop_without_the_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("DNSB_RUN_SUMMARY", raising=False)
    generator.write_run_summary(generator.build_run_summary())
    assert list(tmp_path.iterdir()) == []
