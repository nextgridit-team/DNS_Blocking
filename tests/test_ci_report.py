"""The run summary and tracking issue are what make a failed build audible."""

import json
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import ci_report  # noqa: E402


def completed(args, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)


class FakeRunner:
    """Record every gh call and answer with scripted results."""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = list(responses or [])

    def __call__(self, args, stdin=None):
        self.calls.append((list(args), stdin))
        if self.responses:
            return self.responses.pop(0)
        return completed(args)


def summary_payload():
    return {
        "generated_at": "2026-12-06 12:00:00 UTC",
        "status": "failed",
        "error": "2 required source(s) could not be read",
        "sources": [
            {"service": "adguard", "group": "social_network", "status": "ok", "entries": 1200},
            {"service": "threatfox", "group": "malware", "status": "failed", "entries": None,
             "reason": "410 Client Error", "url": "https://threatfox.abuse.ch/export/json/x"},
            {"service": "urlhaus", "group": "malware", "status": "failed", "entries": None,
             "reason": "410 Client Error"},
            {"service": "stevenblack_adult", "group": "adult", "status": "skipped", "entries": 0,
             "reason": "dropped below its min_entries floor"},
        ],
    }


def test_summary_lists_status_and_entry_counts_per_source():
    text = ci_report.render_summary(summary_payload())

    assert "**failed**" in text
    assert "1 ok, 2 failed, 1 skipped" in text
    assert "| adguard | social_network | ok | 1200 |" in text
    assert "| threatfox | malware | failed | - | 410 Client Error |" in text
    assert "| stevenblack_adult | adult | skipped | 0 |" in text


def test_summary_without_a_report_says_so():
    text = ci_report.render_summary(None)
    assert "No per-source run report was produced" in text


def test_issue_body_names_the_failing_sources_and_links_the_run():
    body = ci_report.render_issue_body(
        summary_payload(),
        "Update",
        "https://github.com/nextgridit-team/DNS_Blocking/actions/runs/42",
        is_required=lambda service: service != "threatfox" and service != "urlhaus",
    )

    assert "`Update` run finished **failure**" in body
    assert "Optional failures (2) — their previous files were kept:" in body
    assert "`threatfox` — 410 Client Error" in body
    assert "`urlhaus` — 410 Client Error" in body
    assert "actions/runs/42" in body
    assert "Closes" not in body


def test_issue_body_without_report_points_at_the_run_log():
    body = ci_report.render_issue_body(None, "Update Hardening Lists", None)
    assert "No per-source run report was produced" in body


def test_creates_one_tracking_issue_when_none_is_open():
    runner = FakeRunner(
        [
            completed([], stdout="[]"),
            completed([], stdout="https://github.com/nextgridit-team/DNS_Blocking/issues/31\n"),
        ]
    )
    action, number = ci_report.open_or_update_issue(
        "Update", "nextgridit-team/DNS_Blocking", summary_payload(), "https://run/1", runner=runner
    )

    assert (action, number) == ("created", 31)
    create_args, body = runner.calls[-1]
    assert create_args[:2] == ["issue", "create"]
    assert "--title" in create_args
    assert create_args[create_args.index("--title") + 1] == "Scheduled pipeline failure: Update"
    assert "--label" in create_args and "p0" in create_args and "area:ci" in create_args
    assert "threatfox" in body


def test_comments_on_the_existing_issue_instead_of_opening_another():
    runner = FakeRunner(
        [
            completed([], stdout=json.dumps([{"number": 12, "title": "Scheduled pipeline failure: Update"}])),
            completed([], stdout=json.dumps({"comments": []})),
            completed([], stdout=""),
        ]
    )
    action, number = ci_report.open_or_update_issue(
        "Update", "nextgridit-team/DNS_Blocking", summary_payload(), "https://run/2", runner=runner
    )

    assert (action, number) == ("commented", 12)
    comment_args, body = runner.calls[-1]
    assert comment_args[:3] == ["issue", "comment", "12"]
    assert "threatfox" in body


def test_identical_repeat_failure_does_not_spam_the_issue():
    first_body = ci_report.render_issue_body(summary_payload(), "Update", "https://run/1")
    runner = FakeRunner(
        [
            completed([], stdout=json.dumps([{"number": 12, "title": "Scheduled pipeline failure: Update"}])),
            completed([], stdout=json.dumps({"comments": [{"body": first_body}]})),
        ]
    )
    action, number = ci_report.open_or_update_issue(
        "Update", "nextgridit-team/DNS_Blocking", summary_payload(), "https://run/2", runner=runner
    )

    assert (action, number) == ("unchanged", 12)
    assert len(runner.calls) == 2


def test_changed_failing_sources_comment_again():
    first_body = ci_report.render_issue_body(summary_payload(), "Update", "https://run/1")
    changed = summary_payload()
    changed["sources"][1]["reason"] = "timeout after 60s"
    changed["sources"][2]["status"] = "ok"
    changed["sources"][2]["entries"] = 900
    runner = FakeRunner(
        [
            completed([], stdout=json.dumps([{"number": 12, "title": "Scheduled pipeline failure: Update"}])),
            completed([], stdout=json.dumps({"comments": [{"body": first_body}]})),
            completed([], stdout=""),
        ]
    )
    action, number = ci_report.open_or_update_issue(
        "Update", "nextgridit-team/DNS_Blocking", changed, "https://run/3", runner=runner
    )

    assert (action, number) == ("commented", 12)
    assert runner.calls[-1][0][:2] == ["issue", "comment"]


def test_gh_failure_is_reported_not_raised():
    runner = FakeRunner([completed([], stderr="HTTP 403", returncode=1)])
    action, number = ci_report.open_or_update_issue(
        "Update", "nextgridit-team/DNS_Blocking", summary_payload(), None, runner=runner
    )
    assert (action, number) == ("error", None)


def test_cli_summary_always_exits_zero(tmp_path, monkeypatch):
    output = tmp_path / "step-summary.md"
    monkeypatch.delenv("DNSB_RUN_SUMMARY", raising=False)

    assert ci_report.main(["summary", "--summary-file", str(tmp_path / "missing.json"), "--output", str(output)]) == 0
    assert "No per-source run report was produced" in output.read_text(encoding="utf-8")


def test_cli_summary_renders_the_generator_report(tmp_path):
    report = tmp_path / "run-summary.json"
    report.write_text(json.dumps(summary_payload()), encoding="utf-8")
    output = tmp_path / "step-summary.md"

    assert ci_report.main(["summary", "--summary-file", str(report), "--output", str(output)]) == 0
    text = output.read_text(encoding="utf-8")
    assert "threatfox" in text and "410 Client Error" in text


# --- issue #86: a transient resolver outage looked exactly like two dead feeds.
# The issue body has to say which failure refused the publish.


def outage_payload():
    """The 2026-12-10 02:50Z failure: one required read failure plus the two 410s."""
    return {
        "generated_at": "2026-12-10 02:48:21 UTC",
        "status": "failed",
        "error": "1 required source(s) could not be read",
        "sources": [
            {
                "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
                "status": "failed",
                "reason": 'Failed to resolve "raw.githubusercontent.com"',
            },
            {"service": "threatfox", "status": "failed",
             "reason": "410 Client Error: Gone"},
            {"service": "urlhaus", "status": "failed",
             "reason": "410 Client Error: Gone"},
        ],
    }


def test_a_required_failure_is_named_apart_from_the_optional_ones():
    body = ci_report.render_issue_body(outage_payload(), "Update", None)

    assert "Required failures (1) — the run refused to write outputs:" in body
    assert "Optional failures (2) — their previous files were kept:" in body
    assert "StevenBlack" in body
    assert "Verdict: a required source could not be read" in body
    assert "published feeds are unchanged" in body


def test_an_all_optional_failure_does_not_claim_the_publish_was_refused():
    body = ci_report.render_issue_body(summary_payload(), "Update", None)

    assert "Required failures" not in body
    assert "Optional failures (2)" in body
    assert "last good files are still being served" in body


def test_an_untagged_failure_is_required_because_it_cannot_be_proven_survivable():
    payload = {"status": "failed", "sources": [{"status": "failed", "reason": "boom"}]}
    required, optional = ci_report.split_failures(payload)
    assert len(required) == 1 and optional == []


def test_the_default_rule_reads_the_shipped_source_policies():
    required, optional = ci_report.split_failures(outage_payload())
    assert [row.get("service") for row in optional] == ["threatfox", "urlhaus"]
    assert required[0].get("url", "").endswith("alternates/porn/hosts")


def test_a_rule_that_cannot_load_treats_every_failure_as_required(monkeypatch):
    monkeypatch.setattr(ci_report, "load_required_rule", lambda: None)

    body = ci_report.render_issue_body(summary_payload(), "Update", None)

    assert "Required failures (2)" in body
    assert "Optional failures" not in body
    assert "a required source could not be read" in body


def test_a_broken_rule_cannot_hide_a_failure():
    def explode(service):
        raise RuntimeError("policy file is unreadable")

    required, optional = ci_report.split_failures(summary_payload(), is_required=explode)
    assert len(required) == 2 and optional == []


def test_classification_does_not_change_the_deduplication_fingerprint():
    """De-duplication keys on what failed, so re-rendering must not respam."""
    summary = outage_payload()
    before = ci_report.source_fingerprint(summary)
    ci_report.render_issue_body(summary, "Update", None)
    assert ci_report.source_fingerprint(summary) == before
    assert "threatfox:410 Client Error: Gone" in before
