"""The machine-readable docs are generated, and their counts are the published ones.

Issue #24: ``llms.txt``, ``llms-full.txt`` and ``repo-index.json`` were written
by hand on 2026-04-27 and nothing regenerated them. They still named the
repository by its pre-rename owner and carried no list counts at all, so a
reader had no way to compare them against the feeds that ship today.

These tests pin the fix from both ends:

- generating twice from the same tree is byte-identical, and generating from the
  committed tree reproduces the committed files exactly (so the docs cannot
  drift without a failing test),
- every count printed in the docs equals the number in the matching
  ``<layer>/quality_report.json``, and every path the docs advertise exists.
"""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import generate_docs  # noqa: E402  (path set up above)

DOCS: Dict[str, Path] = {
    "llms": REPO_ROOT / "llms.txt",
    "llms_full": REPO_ROOT / "llms-full.txt",
    "repo_index": REPO_ROOT / "repo-index.json",
}

CANONICAL_OWNER = "nextgridit-team"
CANONICAL_REPO = "DNS_Blocking"

GITHUB_URL = re.compile(
    r"(?:github\.com|raw\.githubusercontent\.com)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
)

#: ``- `services`: 1,330 files, 2,150,849 domains (validation report ...)``
SIZE_LINE = re.compile(
    r"^- `(?P<layer>[a-z_]+)`: (?P<files>[\d,]+) files, (?P<count>[\d,]+) "
    r"(?P<unit>domains|RPZ rules) \(validation report `(?P<stamp>[^`]+)`",
    re.MULTILINE,
)


def _report(layer: str) -> dict:
    return json.loads((REPO_ROOT / layer / "quality_report.json").read_text(encoding="utf-8"))


def _write_layers(root: Path, services_domains: int = 10) -> None:
    """Lay out the minimum tree the generator reads, with small fake reports."""
    (root / "services" / "lists" / "abuse").mkdir(parents=True)
    (root / "services" / "lists" / "adult").mkdir(parents=True)
    (root / "security" / "lists" / "malware").mkdir(parents=True)
    (root / "rpz" / "lists" / "malware").mkdir(parents=True)
    (root / "services" / "recommended").mkdir(parents=True)
    (root / "security" / "recommended").mkdir(parents=True)
    (root / "rpz" / "recommended").mkdir(parents=True)
    (root / "hardening" / "categories").mkdir(parents=True)
    (root / "hardening" / "active_impersonation" / "categories").mkdir(parents=True)
    (root / "tunneling").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)

    for relative in (
        "services/recommended/home_safe.txt",
        "services/recommended/family.txt",
        "services/recommended/aggressive.txt",
        "security/recommended/security.txt",
        "rpz/recommended/security.rpz",
        "services/README.md",
        "security/README.md",
        "rpz/README.md",
        "hardening/README.md",
        "hardening/active_impersonation/README.md",
        "tunneling/README.md",
        "hardening/categories/brand_impersonation.txt",
        "hardening/active_impersonation/categories/active_impersonation.txt",
        "hardening/active_impersonation/categories/active_impersonation.rpz",
    ):
        (root / relative).write_text("stub\n", encoding="utf-8")

    reports = {
        "services": (
            services_domains,
            [
                {"group": "abuse", "domain_count": services_domains - 4},
                {"group": "adult", "domain_count": 4},
            ],
        ),
        "security": (7, [{"group": "malware", "domain_count": 7}]),
        "rpz": (7, [{"group": "malware", "domain_count": 7}]),
    }
    for layer, (total, files) in reports.items():
        (root / layer / "quality_report.json").write_text(
            json.dumps(
                {
                    "generated_at": "2026-11-01T02:00:00.123456+00:00",
                    "issues": [],
                    "profile": layer,
                    "status": "passed",
                    "summary": {
                        "files_checked": len(files),
                        "issues": 0,
                        "total_domains": total,
                    },
                    "files": [
                        {"group": entry["group"], "domain_count": entry["domain_count"]}
                        for entry in files
                    ],
                }
            ),
            encoding="utf-8",
        )

    crons = {
        "update.yml": "0 2 * * *",
        "update_twisted.yml": "0 4 * * 0,2,4,6",
        "update_active_impersonation.yml": "30 5 * * *",
    }
    for name, cron in crons.items():
        (root / ".github" / "workflows" / name).write_text(
            f"name: {name}\non:\n  schedule:\n    - cron: '{cron}'\n", encoding="utf-8"
        )


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _write_layers(root)
    return root


def test_committed_documents_match_the_generator():
    """The drift gate: a hand edit or a stale report shows up here."""
    stale = [path.name for path in generate_docs.stale_documents(REPO_ROOT)]
    assert not stale, (
        "machine-readable docs are out of date with the tree: "
        + ", ".join(sorted(stale))
        + "; run python3 scripts/generate_docs.py"
    )


def test_generation_is_deterministic():
    first = generate_docs.generate(REPO_ROOT)
    second = generate_docs.generate(REPO_ROOT)
    assert first == second


def test_docs_quote_the_validation_report_totals():
    """Every printed size must equal the report it claims to come from."""
    text = DOCS["llms"].read_text(encoding="utf-8")
    seen = {}
    for match in SIZE_LINE.finditer(text):
        seen[match.group("layer")] = match
    assert set(seen) == {"services", "security", "rpz"}, "missing a layer size line"
    for layer, match in seen.items():
        report = _report(layer)
        assert int(match.group("files").replace(",", "")) == report["summary"]["files_checked"]
        assert int(match.group("count").replace(",", "")) == report["summary"]["total_domains"]
        stamp = match.group("stamp")
        assert stamp == generate_docs.normalize_stamp(report["generated_at"])


def test_repo_index_layer_stats_match_the_reports():
    index = json.loads(DOCS["repo_index"].read_text(encoding="utf-8"))
    for layer in ("services", "security", "rpz"):
        report = _report(layer)
        stats = index["layers"][layer]["stats"]
        assert stats["files"] == report["summary"]["files_checked"]
        assert index["layers"][layer]["quality_report"] == f"{layer}/quality_report.json"
        counts = [v for k, v in stats.items() if k in ("domains", "RPZ_rules")]
        assert counts == [report["summary"]["total_domains"]]
    assert index["generated_by"] == "scripts/generate_docs.py"


def test_repo_index_points_at_the_canonical_repository():
    index = json.loads(DOCS["repo_index"].read_text(encoding="utf-8"))
    assert index["repository"] == f"https://github.com/{CANONICAL_OWNER}/{CANONICAL_REPO}"


@pytest.mark.parametrize("name", sorted(DOCS))
def test_no_document_names_a_foreign_owner(name):
    text = DOCS[name].read_text(encoding="utf-8")
    foreign = sorted(
        {
            f"{owner}/{repo}"
            for owner, repo in GITHUB_URL.findall(text)
            if repo == CANONICAL_REPO and owner != CANONICAL_OWNER
        }
    )
    assert not foreign, f"{name} still points at {', '.join(foreign)}"
    assert f"{CANONICAL_OWNER}/{CANONICAL_REPO}" in text, f"{name} never names the repo"


def test_every_documented_path_exists():
    """A path in the index that is not in the tree is the defect, restated."""
    index = json.loads(DOCS["repo_index"].read_text(encoding="utf-8"))
    for layer, entry in index["layers"].items():
        for key in ("readme", "quality_report"):
            value = entry.get(key)
            if value:
                assert (REPO_ROOT / value).is_file(), f"{layer}.{key} -> {value} is gone"
    for profile in index["recommended_profiles"]:
        assert (REPO_ROOT / profile["path"]).is_file(), profile["path"]
        assert profile["raw_url"].startswith(
            f"https://raw.githubusercontent.com/{CANONICAL_OWNER}/{CANONICAL_REPO}/main/"
        )


def test_documents_name_the_refresh_step():
    for name in ("llms", "llms_full"):
        text = DOCS[name].read_text(encoding="utf-8")
        assert "scripts/generate_docs.py" in text
        assert "do not edit by hand" in text


def test_schedule_wording_comes_from_the_workflows():
    llms = DOCS["llms"].read_text(encoding="utf-8")
    assert "Daily at 02:00 UTC" in llms
    assert "Sunday, Tuesday, Thursday, and Saturday at 04:00 UTC" in llms
    assert "Daily at 05:30 UTC" in llms


@pytest.mark.parametrize(
    "expression, expected",
    [
        ("0 2 * * *", "Daily at 02:00 UTC"),
        ("30 5 * * *", "Daily at 05:30 UTC"),
        ("0 4 * * 0,2,4,6", "Sunday, Tuesday, Thursday, and Saturday at 04:00 UTC"),
        ("0 4 * * 1", "Monday at 04:00 UTC"),
    ],
)
def test_describe_cron(expression, expected):
    assert generate_docs.describe_cron(expression) == expected


@pytest.mark.parametrize("expression", ["@daily", "0 2 */2 * *", "0 * * * *", "0 2 * * 9"])
def test_describe_cron_refuses_shapes_it_does_not_model(expression):
    with pytest.raises(generate_docs.DocGenerationError):
        generate_docs.describe_cron(expression)


def test_generation_follows_the_tree_and_reports(tree):
    """Counts move with the reports, so the docs cannot keep old numbers."""
    written = generate_docs.write_documents(tree)
    assert len(written) == 3
    assert generate_docs.stale_documents(tree) == []

    text = (tree / "llms.txt").read_text(encoding="utf-8")
    assert "10 domains" in text

    report_path = tree / "services" / "quality_report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["summary"]["total_domains"] = 424242
    report["files"][0]["domain_count"] = 424238
    report_path.write_text(json.dumps(report), encoding="utf-8")

    stale = [path.name for path in generate_docs.stale_documents(tree)]
    assert stale == ["llms.txt", "llms-full.txt", "repo-index.json"]

    generate_docs.write_documents(tree)
    assert "424,242 domains" in (tree / "llms.txt").read_text(encoding="utf-8")


def test_missing_quality_report_is_reported_not_guessed(tree):
    (tree / "rpz" / "quality_report.json").unlink()
    with pytest.raises(generate_docs.DocGenerationError) as excinfo:
        generate_docs.generate(tree)
    assert "rpz/quality_report.json" in str(excinfo.value)


def test_check_mode_fails_on_a_hand_edited_document(tree):
    generate_docs.write_documents(tree)
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "generate_docs.py"), "--check", "--root", str(tree)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    (tree / "llms.txt").write_text("hand edited\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "generate_docs.py"), "--check", "--root", str(tree)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert "stale: llms.txt" in result.stderr


def test_update_script_regenerates_the_docs_after_validation():
    lines = (REPO_ROOT / "update.sh").read_text(encoding="utf-8").splitlines()
    steps = [
        index
        for index, line in enumerate(lines)
        if "scripts/" in line and line.strip().startswith("python3")
    ]
    assert len(steps) == len(generate_docs.REPORTED_LAYERS) + 1, (
        "update.sh should run generator, validator, doc generator and tunneling"
    )
    validate_at = next(i for i, l in enumerate(lines) if "validate_lists.py" in l)
    docs_at = next(i for i, l in enumerate(lines) if "generate_docs.py" in l)
    assert docs_at > validate_at, "docs must be generated from fresh validation reports"


def test_update_workflow_stages_the_machine_readable_docs():
    text = (REPO_ROOT / ".github" / "workflows" / "update.yml").read_text(encoding="utf-8")
    add_line = next(
        line for line in text.splitlines() if line.strip().startswith("git add ")
    )
    for name in generate_docs.OUTPUT_FILES.values():
        assert name in add_line, f"update.yml does not publish {name}"


def test_readme_links_to_the_generated_docs():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for name in generate_docs.OUTPUT_FILES.values():
        assert name in readme
