"""Execute the operator commands the status page tells people to copy.

`FEED_STATUS.md` hands subscribers two `curl | python3 -c` one-liners and a
checksum claim. Nothing ran them. A renamed column, a moved report field or a
reworded key would leave the page quietly wrong while every other test stayed
green - and the person it fails is the one least able to debug it, because they
were handed the command precisely because they do not want to read our code.

These tests rewrite each documented command to read the file already in the tree
instead of fetching it, run it, and check that the output agrees with the JSON it
was given.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DOC = REPO_ROOT / "FEED_STATUS.md"
RAW = "https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/"

BLOCK = re.compile(r"```bash\n(.*?)```", re.S)


def documented_commands():
    """Return every bash block in the page, in order."""
    return [block for block in BLOCK.findall(DOC.read_text(encoding="utf-8"))]


def localise(command: str, root: Path) -> str:
    """Point a documented `curl` at the file in the tree instead of GitHub."""
    return re.sub(
        r"curl -s " + re.escape(RAW) + r"(\S+)",
        lambda m: f"cat {root / m.group(1)}",
        command,
    )


def run(command: str):
    """Run one documented block locally; a `head` reader may end it with SIGPIPE."""
    return subprocess.run(
        ["bash", "-o", "pipefail", "-c", localise(command, REPO_ROOT)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )


def files_named(command: str):
    return re.findall(re.escape(RAW) + r"(\S+)", command)


def test_the_page_has_commands_to_run():
    commands = documented_commands()
    assert commands, "no bash blocks found - the guard would pass vacuously"
    assert any("python3 -c" in command for command in commands)


@pytest.mark.parametrize("command", documented_commands())
def test_every_documented_command_exits_cleanly(command):
    named = files_named(command)
    if not named:
        pytest.skip("block does not read a published file")
    missing = [name for name in named if not (REPO_ROOT / name).exists()]
    if missing:
        # The page documents the inventory before its producer has merged.
        pytest.skip(f"not in this tree yet: {missing}")

    result = run(command)

    # A block that pipes into `head` stops the reader early; that is the block
    # working as documented, not a failure.
    allowed = {0, 141} if "head" in command else {0}
    assert result.returncode in allowed, result.stderr
    assert "Traceback" not in result.stderr, result.stderr


def test_the_inventory_one_liner_reports_the_rows_that_are_not_fresh():
    """The command must agree with the data, not merely run."""
    inventory = REPO_ROOT / "feed_inventory.json"
    if not inventory.exists():
        pytest.skip("feed_inventory.json is not in this tree yet")

    command = next(c for c in documented_commands() if "feed_inventory.json" in c)
    result = run(command)

    printed = [line for line in result.stdout.splitlines() if line.strip()]
    data = json.loads(inventory.read_text(encoding="utf-8"))
    expected = [row for row in data["feeds"] if not row["fresh"]]

    assert len(printed) == len(expected)
    for line, row in zip(printed, expected):
        assert row["path"] in line
        assert row["status"] in line


def test_the_unavailable_sources_one_liner_names_real_services():
    report = REPO_ROOT / "services" / "quality_report.json"
    command = next(
        c for c in documented_commands() if "quality_report.json" in c and "unavailable_sources" in c
    )
    result = run(command)

    assert result.returncode in {0, 141}, result.stderr
    data = json.loads(report.read_text(encoding="utf-8"))
    documented = {entry["service"] for entry in data.get("unavailable_sources") or []}
    printed = {line.split(" — ")[0] for line in result.stdout.splitlines() if " — " in line}
    assert printed == documented


def test_the_checksum_claim_holds_for_the_shipped_inventory():
    """`sha256` must be what `sha256sum` says about the file in this tree.

    The page tells subscribers they can compare a download against the inventory.
    If that number is not the hash of the bytes we ship, the page teaches a check
    that fails on correct data.
    """
    inventory = REPO_ROOT / "feed_inventory.json"
    if not inventory.exists():
        pytest.skip("feed_inventory.json is not in this tree yet")

    import hashlib

    data = json.loads(inventory.read_text(encoding="utf-8"))
    checked = 0
    for row in data["feeds"]:
        path = REPO_ROOT / row["path"]
        if not path.exists() or not row.get("sha256"):
            continue
        checked += 1
        assert (
            hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
        ), f"{row['path']}: published sha256 is not the hash of the published file"
    assert checked, "no row could be checked - the guard would pass vacuously"
