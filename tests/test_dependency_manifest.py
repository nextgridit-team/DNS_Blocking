"""The dependency manifest is the single source of the Python dependency set.

Before this existed, each workflow named its own packages with no versions
(``pip install dnstwist dnspython pytest``), so CI could pick up a dnstwist
release whose CLI no longer matched what ``scripts/generate_twisted.py``
shells out to, and a fresh local venv had nothing to install from.
"""

from pathlib import Path
import re
import subprocess
import sys

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
REQUIREMENTS = REPO_ROOT / "requirements.txt"
DEV_REQUIREMENTS = REPO_ROOT / "requirements-dev.txt"

sys.path.insert(0, str(REPO_ROOT / "scripts"))

#: Workflows that run pipeline scripts and the test suite, so must come from
#: the manifest rather than an inline package list.
PIPELINE_WORKFLOWS = ("update.yml", "update_twisted.yml", "update_active_impersonation.yml")

PIN_RE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)==(?P<version>[A-Za-z0-9_.!+-]+)$")

#: Third-party modules the pipeline imports, mapped to their distribution name.
REQUIRED_DISTRIBUTIONS = {
    "requests": "requests",
    "dns": "dnspython",
    "dnstwist": "dnstwist",
}


def _requirement_lines(path: Path) -> list:
    """Return the requirement lines of ``path`` without comments or blanks."""
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def _pip_install_lines(name: str) -> list:
    """Return pip install commands in a workflow, excluding the pip self-upgrade."""
    return [
        line.strip()
        for line in (WORKFLOWS / name).read_text(encoding="utf-8").splitlines()
        if "pip install" in line and "--upgrade" not in line
    ]


def _pinned_name(line: str):
    """Return the distribution name of a ``name==version`` line, else None."""
    match = PIN_RE.match(line)
    return match.group("name") if match else None


def test_runtime_manifest_exists():
    assert REQUIREMENTS.is_file(), "requirements.txt is the pipeline dependency set"


def test_every_runtime_requirement_is_exactly_pinned():
    lines = _requirement_lines(REQUIREMENTS)
    assert lines, "requirements.txt declares no dependencies"
    for line in lines:
        assert PIN_RE.match(line), f"unpinned requirement: {line}"


def test_dev_manifest_includes_the_runtime_manifest():
    assert DEV_REQUIREMENTS.is_file()
    assert "-r requirements.txt" in _requirement_lines(DEV_REQUIREMENTS)


def test_dev_manifest_pins_pytest():
    assert "pytest" in {_pinned_name(line) for line in _requirement_lines(DEV_REQUIREMENTS)}


def test_runtime_manifest_covers_third_party_imports():
    runtime = {(_pinned_name(line) or "").lower() for line in _requirement_lines(REQUIREMENTS)}
    for module, distribution in REQUIRED_DISTRIBUTIONS.items():
        assert distribution in runtime, f"{module} is imported but {distribution} is not pinned"


def test_pipeline_workflows_install_from_the_manifest():
    for name in PIPELINE_WORKFLOWS:
        installs = _pip_install_lines(name)
        assert installs, f"{name} installs no dependencies"
        for line in installs:
            # Either requirements.txt or requirements-dev.txt, never a bare list.
            assert re.search(r"-r\s+requirements(-dev)?\.txt", line), f"{name} installs ad hoc: {line}"


def test_pipeline_workflows_do_not_name_packages_inline():
    for name in PIPELINE_WORKFLOWS:
        for line in _pip_install_lines(name):
            assert "pip install dnstwist" not in line, name
            assert "pip install requests" not in line, name
            assert not re.search(r"pip install\s+\S*(dnspython|pytest)", line), f"{name}: {line}"


def test_dnstwist_cli_accepts_the_flags_generate_twisted_passes():
    # dnstwist is shelled out to with these flags; an upgrade that renames or
    # drops one makes every seed fail and the published lists empty.
    pytest.importorskip("dnstwist")

    import generate_twisted  # noqa: E402

    target = {
        "threads": 4,
        "mxcheck": True,
        "fuzzers": ["addition", "bitsquatting"],
        "dictionary": "scripts/hardening_targets.json",
        "tld_dictionary": "scripts/hardening_targets.json",
    }
    command = generate_twisted.build_dnstwist_command("example.com", target, "127.0.0.1:5354", None)
    result = subprocess.run(command[:3] + ["--help"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    help_text = result.stdout

    flags = [arg for arg in command if arg.startswith("--")]
    assert "--registered" in flags
    for flag in flags:
        assert flag in help_text, f"pinned dnstwist does not accept {flag}"
