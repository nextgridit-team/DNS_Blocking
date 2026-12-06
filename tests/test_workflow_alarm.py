"""A red scheduled run must produce something a human sees.

46 consecutive failed Update runs left no issue, no notification and no badge
change, so the published trees aged from 2026-10-21 to 2026-12-06 unnoticed.
These tests pin the alarm wiring in the workflows that publish.
"""

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

ALARMED_WORKFLOWS = ("update.yml", "update_twisted.yml", "update_active_impersonation.yml")


def workflow_text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def step_body(text: str, name: str) -> str:
    start = text.index(f"- name: {name}")
    end = text.find("- name: ", start + 1)
    if end == -1:
        end = text.find("- uses: ", start + 1)
    return text[start:] if end == -1 else text[start:end]


def test_publishers_can_write_issues():
    for name in ALARMED_WORKFLOWS:
        assert "issues: write" in workflow_text(name), name
        assert "contents: write" in workflow_text(name), name


def test_publishers_open_or_update_a_tracking_issue_on_failure():
    for name in ALARMED_WORKFLOWS:
        text = workflow_text(name)
        alarm = step_body(text, "Open or update the failure tracking issue")
        assert "if: failure()" in alarm, name
        assert "scripts/ci_report.py issue" in alarm, name
        assert "--run-url" in alarm, name


def test_publishers_publish_a_per_source_job_summary():
    for name in ALARMED_WORKFLOWS:
        text = workflow_text(name)
        summary = step_body(text, "Publish per-source run summary") if "Publish per-source run summary" in text else step_body(text, "Publish run summary")
        assert "if: always()" in summary, name
        assert "ci_report.py summary" in summary, name
        assert "GITHUB_STEP_SUMMARY" in summary, name


def test_update_workflow_gates_on_fresh_output_after_building():
    text = workflow_text("update.yml")
    gate = step_body(text, "Verify outputs are fresh")
    assert "check_freshness.py" in gate
    assert "--max-age-days 1" in gate
    # The gate must run after the build, otherwise it only re-reads the age of
    # the tree it was already known to be rebuilding.
    assert text.index("- name: Run update script") < text.index("- name: Verify outputs are fresh")


def test_update_workflow_hands_the_generator_a_report_path():
    text = workflow_text("update.yml")
    assert "DNSB_RUN_SUMMARY:" in text
    assert "run-summary.json" in text


def test_freshness_monitor_runs_daily_and_alarms():
    text = workflow_text("freshness.yml")
    assert "schedule:" in text
    assert "cron: '0 6 * * *'" in text
    assert "check_freshness.py --max-age-days 3" in text
    assert "issues: write" in text
    assert "ci_report.py issue" in text
    assert step_body(text, "Open or update the failure tracking issue").count("if: failure()") == 1
