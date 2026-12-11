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
    schedule = index["update_schedule"]
    assert schedule["workflows"][".github/workflows/update.yml"]["schedule"] == "Monday at 03:15 UTC"
    assert schedule["workflows"][".github/workflows/extra.yml"]["name"] == "Extra Publisher"
    assert schedule["workflows"][".github/workflows/extra.yml"]["cron"] == "30 5 * * *"
    # The long-standing keys consumers read stay put, and keep their meaning.
    assert schedule["services"] == "Monday at 03:15 UTC"
    assert schedule["extra"] == "daily at 05:30 UTC"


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


def test_optional_layer_outputs_keep_the_published_keys_and_targets():
    """Regression: a stem collision silently re-pointed a published key.

    ``active_impersonation.txt`` and ``active_impersonation.rpz`` share a stem,
    so a generator that keys outputs by stem drops ``active_impersonation_rpz``
    and points ``active_impersonation`` at the RPZ zone. A consumer of the key
    then gets an RPZ document where a hosts list used to be.
    """
    index = generate_repo_docs.build_index(REPO_ROOT)
    hardening = index["layers"]["hardening"]
    expected = {
        "brand_impersonation": "hardening/categories/brand_impersonation.txt",
        "active_impersonation": "hardening/active_impersonation/categories/active_impersonation.txt",
        "active_impersonation_rpz": "hardening/active_impersonation/categories/active_impersonation.rpz",
    }
    for key, path in expected.items():
        assert hardening[key] == path, key


def test_no_two_published_keys_point_at_the_same_output():
    index = generate_repo_docs.build_index(REPO_ROOT)
    hardening = index["layers"]["hardening"]
    keys = [key for key, _ in generate_repo_docs.HARDENING_OUTPUTS]
    paths = [hardening[key] for key in keys]
    assert len(set(paths)) == len(paths), paths
    for key in keys:
        assert hardening["outputs"][key]["path"] == hardening[key]
    # The RPZ twin must not be the only copy of the hosts list's name.
    assert hardening["active_impersonation"].endswith(".txt")
    assert hardening["active_impersonation_rpz"].endswith(".rpz")


def test_published_schedule_keys_survive_regeneration():
    index = generate_repo_docs.build_index(REPO_ROOT)
    schedule = index["update_schedule"]
    for key in ("services", "hardening", "active_impersonation", "freshness"):
        assert key in schedule, key
        assert isinstance(schedule[key], str), key
        assert schedule[key].endswith("UTC"), schedule[key]


def test_every_documented_path_exists():
    """A doc that names a file the tree does not have is the original defect."""
    index = generate_repo_docs.build_index(REPO_ROOT)
    for name, layer in index["layers"].items():
        if layer.get("readme"):
            assert (REPO_ROOT / layer["readme"]).is_file(), (name, layer["readme"])
        if layer.get("quality_report"):
            assert (REPO_ROOT / layer["quality_report"]).is_file(), name
        for output, detail in (layer.get("outputs") or {}).items():
            # A layer's output is a file (hardening) or a directory (tunneling).
            assert (REPO_ROOT / detail["path"]).exists(), (name, output)
    for profile in index["recommended_profiles"]:
        assert (REPO_ROOT / profile["path"]).is_file(), profile["path"]
    for path in index["key_docs"]:
        assert (REPO_ROOT / path).is_file(), path


def test_missing_quality_report_degrades_instead_of_crashing(tmp_path):
    root = build_tree(tmp_path)
    (root / "rpz" / "quality_report.json").unlink()
    documents = generate_repo_docs.generate(root)
    index = json.loads(documents["repo-index.json"])
    assert index["layers"]["rpz"]["counts"]["domains"] is None
    assert "n/a" in documents["llms.txt"]


def test_every_top_level_doc_is_indexed():
    """A doc nobody indexes is a doc an LLM reader never finds.

    `DNS_Bypass.md` is linked from the README's Related Docs and was absent from
    `key_docs` in all three generated files, so the machine-readable surface
    described the repo without it. This pins the direction the other test does
    not: every top-level markdown file must be inside the index.
    """
    index = generate_repo_docs.build_index(REPO_ROOT)
    indexed = set(index["key_docs"])
    top_level = {path.name for path in REPO_ROOT.glob("*.md")}
    missing = sorted(top_level - indexed)
    assert not missing, f"top-level docs are not in key_docs: {missing}"
