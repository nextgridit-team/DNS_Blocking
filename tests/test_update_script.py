import os
import shutil
import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
UPDATE_SCRIPT = REPO_ROOT / "update.sh"

STUB_STEPS = {
    "generator.py": 'print("generator ok")\n',
    "validate_lists.py": 'print("validate ok")\n',
    "tunneling.py": 'print("tunneling ok")\n',
    "generate_repo_docs.py": 'print("docs ok")\n',
    "feed_inventory.py": 'print("inventory ok")\n',
}


def _stage_script(tmp_path: Path) -> Path:
    """Copy update.sh into an isolated tree with stub pipeline steps."""
    script = tmp_path / "update.sh"
    shutil.copy(UPDATE_SCRIPT, script)
    script.chmod(0o755)
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    for name, body in STUB_STEPS.items():
        (scripts_dir / name).write_text(body, encoding="utf-8")
    return script


def test_update_script_has_bash_shebang():
    first_line = UPDATE_SCRIPT.read_text(encoding="utf-8").splitlines()[0]
    assert first_line == "#!/usr/bin/env bash"


def test_update_script_enables_strict_mode():
    lines = UPDATE_SCRIPT.read_text(encoding="utf-8").splitlines()
    assert "set -euo pipefail" in lines[:5]


def test_update_script_is_syntactically_valid():
    result = subprocess.run(["bash", "-n", str(UPDATE_SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_update_script_runs_as_direct_executable(tmp_path):
    # execve() of a script with no shebang raises ENOEXEC; callers such as
    # subprocess without shell=True, systemd units and container ENTRYPOINTs do
    # not fall back to bash the way an interactive shell does.
    script = _stage_script(tmp_path)
    assert os.access(script, os.X_OK), "update.sh is not executable"
    result = subprocess.run([str(script)], capture_output=True, text=True, cwd=str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "generator ok" in result.stdout
    assert "validate ok" in result.stdout
    assert "tunneling ok" in result.stdout
    assert "docs ok" in result.stdout
    assert "inventory ok" in result.stdout


def test_staged_update_script_fails_on_undefined_variable(tmp_path):
    # set -u must be active, otherwise a typo'd variable silently expands to "".
    script = _stage_script(tmp_path)
    script.write_text(
        script.read_text(encoding="utf-8") + '\nexport DNSB_TEST_UNSET="${DNSB_TYPO_VAR}"\n',
        encoding="utf-8",
    )
    result = subprocess.run([str(script)], capture_output=True, text=True, cwd=str(tmp_path))
    assert result.returncode != 0
    assert "unbound variable" in result.stderr or "unbound variable" in result.stdout
