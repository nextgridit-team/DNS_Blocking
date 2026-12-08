import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _step_names(text: str) -> list:
    return re.findall(r"^\s*- name: (.+)$", text, re.MULTILINE)


def _step_body(text: str, name: str) -> str:
    start = text.index(f"- name: {name}")
    end = text.find("- name: ", start + 1)
    return text[start:] if end == -1 else text[start:end]


def test_twisted_job_defaults_to_the_runners_own_resolver():
    text = _text("update_twisted.yml")
    # Hardcoding a resolver address made the job depend on a sidecar that only
    # existed on one host: the nexus runner has no 127.0.0.1:5354, so the probe
    # timed out and every hardening run failed (#53). The default is now "prove
    # whatever resolver this runner already has".
    assert "DNSTWIST_NAMESERVERS: ${{ vars.DNSTWIST_NAMESERVERS || '' }}" in text
    assert "127.0.0.1:5354" not in text


def test_twisted_job_probes_the_resolver_before_generating():
    text = _text("update_twisted.yml")
    names = _step_names(text)
    assert names.index("Verify build resolver") < names.index("Generate Hardening Lists")
    assert "build_resolver.py" in _step_body(text, "Verify build resolver")


def test_active_impersonation_job_defaults_to_the_runners_own_resolver():
    text = _text("update_active_impersonation.yml")
    assert "ACTIVE_IMPERSONATION_NAMESERVERS:" in text
    assert "127.0.0.1:5354" not in text
    # The audit resolves hostnames itself, so the probe has to cover that env too.
    names = _step_names(text)
    assert names.index("Verify build resolver") < names.index("Generate Active Impersonation Review")
    body = _step_body(text, "Verify build resolver")
    assert "ACTIVE_IMPERSONATION_NAMESERVERS" in body
    # Empty variable must still verify something rather than skip the gate.
    assert "build_resolver.py --compare-system" in body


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
