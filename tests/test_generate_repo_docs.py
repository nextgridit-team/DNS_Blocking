"""The machine-readable docs are generated, not hand-maintained.

``llms.txt``, ``llms-full.txt`` and ``repo-index.json`` were written once on
2026-04-27 and never regenerated, so by wave 4 they still called the personal
``sparksbenjamin`` fork canonical and carried no list counts at all — an LLM or
directory reading them described an April tree. These tests pin the parts that
keep them honest: the counts come from the quality reports, the categories and
schedules come from the tree, and the committed files must equal what the
generator would write today.
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_repo_docs  # noqa: E402

DOCS = ("llms.txt", "llms-full.txt", "repo-index.json")


def build_tree(root: Path, *, domains: int = 12345, files: int = 7) -> Path:
    """Create the minimum tree the generator reads: reports, categories, workflows."""
    for layer, categories in (
        ("services", ("abuse", "tracking")),
        ("security", ("malware",)),
        ("rpz", ("malware",)),
    ):
        for category in categories:
            (root / layer / "lists" / category).mkdir(parents=True, exist_ok=True)
        report = {
            "generated_at": "2026-12-06T02:00:00+00:00",
            "status": "passed",
            "summary": {"files_checked": files, "issues": 0, "total_domains": domains},
            "files": [
                {"group": categories[0], "domain_count": domains, "path": f"{layer}/lists/x.txt"}
            ],
        }
        path = root / layer / "quality_report.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report), encoding="utf-8")
    (root / "services" / "recommended").mkdir(parents=True, exist_ok=True)
    (root / "services" / "recommended" / "home_safe.txt").write_text(
        "# Home Safe\n# Generated: 2026-12-06 02:00:00 UTC\n"
        "# Included categories: abuse, tracking\n# Original domains (before deduplication): 999\n",
        encoding="utf-8",
    )
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    (workflows / "update.yml").write_text(
        "name: Update\non:\n  schedule:\n    - cron: '15 3 * * 1'\n", encoding="utf-8"
    )
    return root


def test_committed_docs_are_what_the_generator_writes_today():
    documents = generate_repo_docs.generate(REPO_ROOT)
    for relative in DOCS:
        committed = (REPO_ROOT / relative).read_text(encoding="utf-8")
        assert committed == documents[relative], (
            f"{relative} is stale; run python3 scripts/generate_repo_docs.py"
        )


def test_check_mode_passes_on_the_committed_docs():
    assert generate_repo_docs.main(["--check"]) == 0


def test_docs_name_the_canonical_repository_not_the_personal_fork():
    documents = generate_repo_docs.generate(REPO_ROOT)
    for relative in DOCS:
        assert "sparksbenjamin" not in documents[relative], relative
        assert "nextgridit-team/DNS_Blocking" in documents[relative], relative


def test_counts_come_from_the_quality_reports(tmp_path):
    root = build_tree(tmp_path, domains=12345, files=7)
    documents = generate_repo_docs.generate(root)

    assert "12,345" in documents["llms.txt"]
    assert "2026-12-06T02:00:00+00:00" in documents["llms.txt"]
    index = json.loads(documents["repo-index.json"])
    assert index["layers"]["services"]["counts"]["domains"] == 12345
    assert index["layers"]["services"]["counts"]["files_checked"] == 7
    assert index["layers"]["services"]["counts"]["status"] == "passed"


def test_counts_follow_a_changed_report_rather_than_a_frozen_number(tmp_path):
    root = build_tree(tmp_path, domains=100)
    generous = build_tree(tmp_path, domains=424242)
    documents = generate_repo_docs.generate(generous)
    assert "424,242" in documents["llms.txt"]
    assert "100" not in json.loads(documents["repo-index.json"])["layers"]["services"]["counts"].values()


def test_categories_come_from_the_tree(tmp_path):
    root = build_tree(tmp_path)
    (root / "services" / "lists" / "brand_new_category").mkdir(parents=True)
    index = generate_repo_docs.build_index(root)
    assert "brand_new_category" in index["layers"]["services"]["categories"]
    assert "adult" not in index["layers"]["services"]["categories"]


def test_update_schedule_is_read_from_the_workflow_files(tmp_path):
    root = build_tree(tmp_path)
    (root / ".github" / "workflows" / "extra.yml").write_text(
        "name: Extra Publisher\non:\n  schedule:\n    - cron: '30 5 * * *'\n", encoding="utf-8"
    )
    index = generate_repo_docs.build_index(root)
    assert index["update_schedule"][".github/workflows/update.yml"]["schedule"] == "Monday at 03:15 UTC"
    assert index["update_schedule"][".github/workflows/extra.yml"]["name"] == "Extra Publisher"
    assert index["update_schedule"][".github/workflows/extra.yml"]["cron"] == "30 5 * * *"


def test_humanize_cron_covers_the_expressions_this_repo_uses():
    assert generate_repo_docs.humanize_cron("0 2 * * *") == "daily at 02:00 UTC"
    assert (
        generate_repo_docs.humanize_cron("0 4 * * 0,2,4,6")
        == "Sunday, Tuesday, Thursday and Saturday at 04:00 UTC"
    )
    # An expression it cannot render is passed through rather than guessed at.
    assert generate_repo_docs.humanize_cron("0 4 1,15 * *") == "0 4 1,15 * *"


def test_check_mode_names_each_stale_doc(tmp_path, capsys):
    root = build_tree(tmp_path)
    for relative, content in generate_repo_docs.generate(root).items():
        (root / relative).write_text(content, encoding="utf-8")
    assert generate_repo_docs.main(["--root", str(root), "--check"]) == 0

    (root / "llms.txt").write_text("stale\n", encoding="utf-8")
    assert generate_repo_docs.main(["--root", str(root), "--check"]) == 1
    assert "stale: llms.txt" in capsys.readouterr().err


def test_missing_quality_report_degrades_instead_of_crashing(tmp_path):
    root = build_tree(tmp_path)
    (root / "rpz" / "quality_report.json").unlink()
    documents = generate_repo_docs.generate(root)
    index = json.loads(documents["repo-index.json"])
    assert index["layers"]["rpz"]["counts"]["domains"] is None
    assert "n/a" in documents["llms.txt"]
