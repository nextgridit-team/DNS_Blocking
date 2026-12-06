import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
BUILD_RESOLVER_DEFAULT = "127.0.0.1:5354"


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _step_names(text: str) -> list:
    return re.findall(r"^\s*- name: (.+)$", text, re.MULTILINE)


def _step_body(text: str, name: str) -> str:
    start = text.index(f"- name: {name}")
    end = text.find("- name: ", start + 1)
    return text[start:] if end == -1 else text[start:end]


def test_twisted_job_defaults_to_the_build_resolver():
    text = _text("update_twisted.yml")
    # A job resolving through the LAN filtering resolver reports blocked
    # candidates as unregistered, which silently shrinks the published lists.
    assert f"DNSTWIST_NAMESERVERS: ${{{{ vars.DNSTWIST_NAMESERVERS || '{BUILD_RESOLVER_DEFAULT}' }}}}" in text


def test_twisted_job_probes_the_resolver_before_generating():
    text = _text("update_twisted.yml")
    names = _step_names(text)
    assert names.index("Verify build resolver") < names.index("Generate Hardening Lists")
    assert "build_resolver.py" in _step_body(text, "Verify build resolver")


def test_active_impersonation_job_defaults_to_the_build_resolver():
    text = _text("update_active_impersonation.yml")
    assert f"'{BUILD_RESOLVER_DEFAULT}'" in text
    assert "ACTIVE_IMPERSONATION_NAMESERVERS:" in text
    # The audit resolves hostnames itself, so the probe has to cover that env too.
    names = _step_names(text)
    assert names.index("Verify build resolver") < names.index("Generate Active Impersonation Review")
    assert "ACTIVE_IMPERSONATION_NAMESERVERS" in _step_body(text, "Verify build resolver")


def test_resolver_workflows_install_from_the_manifest():
    manifest = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "dnspython==" in manifest
    for name in ("update_twisted.yml", "update_active_impersonation.yml"):
        install = [
            line
            for line in _text(name).splitlines()
            if "pip install" in line and "--upgrade pip" not in line
        ]
        assert install, name
        assert all("-r requirements-dev.txt" in line for line in install), name
