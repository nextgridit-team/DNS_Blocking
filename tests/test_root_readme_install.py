"""The repository's own install instructions must match the clients people run.

Two defects motivated these cases, both measured rather than suspected:

* Pi-hole v6 renamed the list screen. v5 kept lists under `Group Management` ->
  `Adlists`, v6 moved them to `Settings` -> `Lists` and made you pick a type.
  The root README and the generated profile README still sent readers to the v5
  `Settings` -> `Blocklists` screen, which does not exist in a current install.
* Unbound refuses to start with an `rpz:` clause unless the `respip` module is
  loaded *first*. Measured on 1.22.0: `module-config: "validator iterator"` exits 1
  with `fatal error: RPZ requires the respip module`, and a hosts list handed over as
  a `zonefile` ends in `fatal error: auth_zones could not be setup`. The README said
  "include it from your RPZ config, reload Unbound", which fails on both counts.

The README is the page a subscriber and a packaging downstream both read, so the
shipped text is pinned here rather than in the guide.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
GENERATOR = REPO_ROOT / "scripts" / "generator.py"

GENERATED_READMES = (
    REPO_ROOT / "services" / "README.md",
    REPO_ROOT / "security" / "README.md",
    REPO_ROOT / "rpz" / "README.md",
)


def readme() -> str:
    return README.read_text(encoding="utf-8")


def flat(text: str) -> str:
    return " ".join(text.split())


def install_section() -> str:
    """The install instructions, whichever heading the README gives them.

    This file has been rewritten more than once (the guide restructure moved these
    steps), so the cases look for the facts rather than pinning one heading.
    """
    text = flat(readme())
    for heading in ("## Quick Start", "## Install In 60 Seconds", "## Per-Client Details"):
        if heading in text:
            return text.split(heading, 1)[1]
    return text


def generator_usage_block() -> list[str]:
    """Return the `"usage": [...]` strings a profile README is built from."""
    source = GENERATOR.read_text(encoding="utf-8")
    start = source.index('"usage": [')
    end = source.index("],", start)
    return re.findall(r'"([^"]*)"', source[start:end])


def test_the_pihole_step_names_the_v6_screen():
    """`Settings` -> `Lists` is where a v6 install keeps its adlists."""
    install = install_section()
    assert "`Settings` → `Lists`" in install, (
        "the root README does not send Pi-hole v6 users to Settings -> Lists"
    )
    assert "`Blocklists`" not in install, (
        "the root README still names the v5 Settings -> Blocklists screen as the destination"
    )


def test_the_pihole_step_keeps_the_v5_escape_hatch_and_names_gravity():
    """v5 readers still exist, and adding a URL is not the same as applying it."""
    install = install_section()
    assert "`Group Management` → `Adlists`" in install, (
        "the root README drops the v5 screen readers may still see"
    )
    assert "`Update Gravity`" in install or "pihole -g" in install, (
        "the root README does not say how to apply the new list"
    )


def test_the_unbound_step_requires_the_respip_module():
    """Without `respip` first, Unbound dies at startup with the RPZ clause loaded."""
    install = install_section()
    assert "respip" in install, "the Unbound step does not mention the respip module"
    assert 'module-config: "respip validator iterator"' in install, (
        "the Unbound step does not give a complete, working module-config line"
    )
    assert "RPZ requires the respip module" in install, (
        "the Unbound step does not name the error a wrong config produces"
    )


def test_the_unbound_step_says_these_files_are_zones_not_hosts_lists():
    """A hosts list as a zonefile is fatal, and the failure message is obscure."""
    install = install_section()
    assert "zone" in install, "the Unbound step does not say these files are zones"
    assert "auth_zones could not be setup" in flat(readme()), (
        "the Unbound step does not name the second failure mode"
    )


def test_the_generator_emits_the_same_pihole_screen():
    """The profile READMEs are regenerated on every publish, so the source must agree."""
    usage = " ".join(generator_usage_block())
    assert "`Settings` → `Lists`" in usage or "**Settings** → **Lists**" in usage, (
        "the generator still writes the v5 Settings -> Blocklists step"
    )
    assert "Blocklists**" not in usage, (
        "the generator still writes the v5 Settings -> Blocklists step"
    )
    assert "Update Gravity" in usage, "the generator does not tell readers to apply the list"


def test_no_generated_readme_emits_the_v5_pihole_screen():
    """The profile READMEs are regenerated on every publish, so they carry the same trap.

    Only the services README spells out the screen path; the security README groups
    Pi-hole with AdGuard Home and names no screen. So the rule is: the v5 screen must
    not be emitted anywhere, and wherever a screen path *is* given it must be v6.
    """
    for path in GENERATED_READMES:
        text = path.read_text(encoding="utf-8")
        assert "**Settings** → **Blocklists**" not in text, (
            f"{path.relative_to(REPO_ROOT)} still points at the v5 screen"
        )

    services = (REPO_ROOT / "services" / "README.md").read_text(encoding="utf-8")
    assert "**Settings** → **Lists**" in services, (
        "services/README.md does not carry the v6 screen the generator emits"
    )
    assert "Update Gravity" in services or "pihole -g" in services, (
        "services/README.md does not say how to apply the list"
    )


def test_the_generated_rpz_readme_carries_the_respip_requirement():
    """The root README links here for RPZ, so this page has to stand on its own.

    It said "reference it from your RPZ configuration or local-zone include path" —
    which is the configuration that fails at startup on a stock Unbound.
    """
    text = (REPO_ROOT / "rpz" / "README.md").read_text(encoding="utf-8")
    assert "respip" in text, "rpz/README.md never mentions the respip module"
    assert "respip validator iterator" in text, (
        "rpz/README.md gives no complete module-config line"
    )
    assert "RPZ requires the respip module" in text, (
        "rpz/README.md does not quote the startup failure an operator will see"
    )
    assert "auth_zones could not be setup" in text, (
        "rpz/README.md does not warn that a hosts list cannot be used as a zonefile"
    )
    assert "these files are zones" in text


def test_the_generator_rpz_usage_matches_the_committed_readme():
    """rpz/README.md is regenerated every publish; the usage block is its source."""
    source = GENERATOR.read_text(encoding="utf-8")
    start = source.index('"rpz": {')
    start = source.index('"usage": [', start) + len('"usage": [')
    end = source.index("],", start)
    usage = re.findall(r'"((?:[^"\\]|\\.)*)"', source[start:end])
    usage = [line.replace('\\"', '"') for line in usage]
    readme_text = (REPO_ROOT / "rpz" / "README.md").read_text(encoding="utf-8")
    assert any("respip" in line for line in usage), (
        "the rpz profile's usage block still has no respip step"
    )
    for line in usage:
        if line:
            assert line in readme_text, f"rpz/README.md is missing a generator line: {line!r}"
