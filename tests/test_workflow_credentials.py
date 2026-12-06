"""Every publisher authenticates with the automatic token, declared explicitly.

Four workflows pushed with the long-lived `PAT_TOKEN` secret while one used
`github.token`, and two of them declared no `permissions:` block at all. That
made one expiring secret the single point of failure for every publisher — the
403s in #2 — and left the others depending on whatever the repository default
happened to be rather than on the workflow's own declaration.

The policy these tests pin is written down in `.github/workflows/README.md`: the
automatic token everywhere, an explicit `permissions:` block in every workflow,
and a PAT only for the documented case where a push has to trigger another
workflow. Parsing is textual, like the other workflow tests: the pipeline venv
carries no YAML library.
"""

import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
POLICY_DOC = WORKFLOWS / "README.md"

#: Same output trees as update.yml, so they publish to this repository.
PUBLISHERS = (
    "update.yml",
    "update_twisted.yml",
    "update_active_impersonation.yml",
    "build_service_cats.yml",
)

#: The only acceptable token expression: the per-run automatic token.
AUTOMATIC_TOKEN = "${{ github.token }}"

#: Marks the single documented case a PAT is still allowed: a push that must
#: itself trigger another workflow. See the policy document.
PAT_MARKER = "# requires-pat:"


def _paths() -> list:
    return sorted(WORKFLOWS.glob("*.yml"))


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _permissions(text: str) -> dict:
    """Return the top-level ``permissions:`` block of a workflow as a dict.

    An empty dict means there is no block (or it is the shorthand form), which
    for a publisher means the token scope comes from repository settings
    instead of from the workflow.
    """
    lines = text.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if re.match(r"^permissions:", line)),
        None,
    )
    if start is None:
        return {}

    scopes = {}
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            break  # next top-level key
        match = re.match(r"^\s+([a-z-]+):\s*(\S+)\s*$", line)
        if match:
            scopes[match.group(1)] = match.group(2)
    return scopes


def test_every_workflow_declares_permissions():
    for path in _paths():
        text = path.read_text(encoding="utf-8")
        assert re.search(r"^permissions:", text, re.MULTILINE), (
            f"{path.name} declares no permissions: block, so its token scope "
            "comes from repository settings"
        )


def test_publishers_grant_contents_write():
    for name in PUBLISHERS:
        assert _permissions(_text(name)).get("contents") == "write", name


def test_alarms_grant_issues_write():
    # The failure alarm opens or comments on the tracking issue; without the
    # scope the alarm fails silently instead of reporting the failure.
    for name in PUBLISHERS:
        text = _text(name)
        if "ci_report.py issue" in text:
            assert _permissions(text).get("issues") == "write", name


def test_publishers_check_out_with_the_automatic_token():
    for name in PUBLISHERS:
        text = _text(name)
        tokens = re.findall(r"^\s+token:\s*(\S.*?)\s*$", text, re.MULTILINE)
        assert tokens, f"{name}: checkout sets no token"
        for token in tokens:
            assert token == AUTOMATIC_TOKEN, f"{name}: checkout uses {token}"


def test_no_workflow_rewrites_origin_to_a_token_url():
    # actions/checkout already persists a credential for `origin`; rewriting the
    # remote to an explicit `x-access-token:` URL replaces the automatic token
    # with a secret, which is how the PAT became load-bearing.
    for path in _paths():
        text = path.read_text(encoding="utf-8")
        assert "x-access-token:" not in text, path.name
        assert "git remote set-url origin" not in text, path.name


def test_alarm_steps_export_the_automatic_token():
    for path in _paths():
        text = path.read_text(encoding="utf-8")
        for export in re.findall(r"GH_TOKEN:\s*(\S.*?)\s*$", text, re.MULTILINE):
            assert export == AUTOMATIC_TOKEN, f"{path.name}: GH_TOKEN is {export}"


def test_pat_used_nowhere_unless_documented():
    for path in _paths():
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), 1
        ):
            if "PAT_TOKEN" not in line:
                continue
            assert PAT_MARKER in line, (
                f"{path.name}:{number} references a PAT without "
                f"'{PAT_MARKER}' on the same line"
            )


def test_policy_document_covers_every_pat_exception():
    document = POLICY_DOC.read_text(encoding="utf-8")
    for path in _paths():
        keeps_pat = any(
            PAT_MARKER in line for line in path.read_text(encoding="utf-8").splitlines()
        )
        if keeps_pat:
            assert path.name in document, (
                f"{path.name} keeps a PAT exception that {POLICY_DOC.name} "
                "does not list"
            )
