"""End-to-end: a dead required source must fail loudly and publish nothing.

The unit tests cover ``assert_no_source_failures`` in isolation, but nothing ran
``python scripts/generator.py`` as the pipeline does. A regression that exited 0
past a dead feed, or that cleared the published tree before giving up, stayed
green: the suite never observed the process exit status or the files on disk.
"""

import os
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = REPO_ROOT / "scripts" / "generator.py"

# Imported by Python before the script runs (PYTHONPATH is staged with it).
# Every upstream answers 403: a permanent failure, so no retry budget is burnt.
DEAD_NETWORK = '''
import requests


def _dead_get(url, *args, **kwargs):
    response = requests.Response()
    response.status_code = 403
    response.url = url
    response.reason = "Forbidden"
    raise requests.exceptions.HTTPError("403 Client Error", response=response)


requests.get = _dead_get
requests.post = _dead_get
'''

CURL_STUB = """#!/bin/sh
echo "curl: (22) The requested URL returned error: 403" >&2
exit 22
"""


def stage_tree(tmp_path: Path) -> Path:
    """Copy the pipeline into a throwaway repo root and seed one output."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "generator.py").write_text(GENERATOR.read_text(encoding="utf-8"), encoding="utf-8")
    for name in ("source_policies.json", "custom_domains.json"):
        (scripts / name).write_text(
            (REPO_ROOT / "scripts" / name).read_text(encoding="utf-8"), encoding="utf-8"
        )

    (tmp_path / "sitecustomize.py").write_text(DEAD_NETWORK, encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(CURL_STUB, encoding="utf-8")
    curl.chmod(0o755)

    seeded = tmp_path / "rpz" / "lists" / "malware" / "urlhaus.rpz"
    seeded.parent.mkdir(parents=True)
    seeded.write_text(
        "; URLhaus\n; Generated: 2026-01-01 00:00:00 UTC\nurlhaus.example CNAME .\n",
        encoding="utf-8",
    )
    return seeded


def run_pipeline(tmp_path: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(tmp_path)
    env["PATH"] = str(tmp_path / "bin") + os.pathsep + env.get("PATH", "")
    env.pop("DNSB_RUN_SUMMARY", None)
    env.pop("DNSB_UNAVAILABLE_SOURCES", None)
    return subprocess.run(
        [sys.executable, str(tmp_path / "scripts" / "generator.py")],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def test_dead_required_source_exits_non_zero(tmp_path):
    stage_tree(tmp_path)

    result = run_pipeline(tmp_path)
    output = result.stdout + result.stderr

    assert result.returncode != 0, output
    assert "required source(s) could not be read" in output
    assert "UPDATE COMPLETE" not in result.stdout


def test_dead_required_source_preserves_published_outputs(tmp_path):
    seeded = stage_tree(tmp_path)
    before = seeded.read_bytes()

    result = run_pipeline(tmp_path)

    assert result.returncode != 0
    assert seeded.read_bytes() == before
    assert sorted(
        path.relative_to(tmp_path).as_posix()
        for path in (tmp_path / "rpz").rglob("*")
        if path.is_file()
    ) == ["rpz/lists/malware/urlhaus.rpz"]
    # No half-written output tree anywhere either.
    assert not (tmp_path / "services").exists()
    assert not (tmp_path / "security").exists()
