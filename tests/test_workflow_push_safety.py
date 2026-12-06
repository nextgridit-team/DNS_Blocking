import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

# Every workflow that publishes to main, and the commit/push step it uses.
# Two scheduled pipelines firing near each other used to end with one run
# rejected (`! [rejected] ... (fetch first)`), and subdomains.yml answered that
# by force-pushing over the other run's commit.
PUBLISHERS = {
    "update.yml": "Commit and push changes",
    "update_twisted.yml": "Commit and Push",
    "update_active_impersonation.yml": "Commit and Push",
    "build_service_cats.yml": "Commit and push changes",
    "subdomains.yml": "Commit and push safely",
}

# One concurrency group per output tree, so same-tree runs queue instead of race.
EXPECTED_GROUPS = {
    "update.yml": "publish-blocklists",
    "build_service_cats.yml": "publish-blocklists",
    "subdomains.yml": "publish-blocklists",
    "update_twisted.yml": "publish-hardening",
    "update_active_impersonation.yml": "publish-hardening",
}


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _step_body(text: str, name: str) -> str:
    start = text.index(f"- name: {name}")
    end = text.find("- name: ", start + 1)
    return text[start:] if end == -1 else text[start:end]


def test_every_publisher_rebases_before_pushing():
    for name, step in PUBLISHERS.items():
        body = _step_body(_text(name), step)
        assert "git rebase origin/main" in body, name
        assert body.index("git rebase origin/main") < body.index("git push"), name


def test_no_workflow_force_pushes():
    for path in WORKFLOWS.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        assert "--force" not in text, path.name
        assert "--force-with-lease" not in text, path.name
        assert "push -f" not in text, path.name
        # A merge that discards the other side of a conflict loses concurrent work.
        assert "--strategy-option ours" not in text, path.name
        assert "-X ours" not in text, path.name


def test_publishers_retry_a_rejected_push():
    for name, step in PUBLISHERS.items():
        body = _step_body(_text(name), step)
        assert "for attempt in 1 2 3 4 5; do" in body, name
        # A rejection caused by another run moving main is retried, not fatal;
        # any other push failure still fails the run.
        assert "*rejected*" in body, name
        assert "unrelated to a concurrent update" in body, name


def test_publishers_share_a_concurrency_group_per_output_tree():
    for name, group in EXPECTED_GROUPS.items():
        text = _text(name)
        assert re.search(rf"^concurrency:\n  group: {group}\n", text, re.MULTILINE), name
        # Queued, not cancelled: dropping a run would lose that tree's update.
        assert "  cancel-in-progress: false" in text, name
