"""Guard the subscriber-facing Unbound instructions in the root README.

Two separate traps sit in front of an operator subscribing the RPZ feed, and the
README has to close both:

1. A hosts list is not a zone. Pointing ``zonefile:`` at one makes Unbound fail
   to parse it (covered by the pre-existing "subscribe the RPZ file" section).
2. A valid zone still does nothing without the ``respip`` module. Measured on
   ``mvance/unbound:1.22.0``: the same config with ``respip`` removed passes
   ``unbound-checkconf`` with ``no errors`` and exit 0, then the daemon exits 1
   with ``fatal error: RPZ requires the respip module`` — and under the packaged
   logging defaults that line goes to syslog, so the operator's symptom is a
   resolver that answers nothing.

These cases pin the second trap: the snippet must name ``respip`` in a real module
chain, wire an ``rpz:`` clause at a ``.rpz`` file, keep the checkconf caveat and
the failure text, name the module-init line that proves it loaded, and keep the
blocked/allow verification the section already had.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"


def flat(section: str) -> str:
    """Collapse markdown line wrapping so phrases can be matched as written."""
    return " ".join(section.split())


def unbound_section() -> str:
    """Return the README's Unbound instructions, up to the next heading."""
    text = README.read_text(encoding="utf-8")
    match = re.search(r"^### Unbound.*?(?=^#{2,3} )", text, re.S | re.M)
    assert match, "the README no longer has an Unbound section"
    return match.group(0)


def config_block() -> str:
    """Return the ``conf`` snippet the instructions tell the operator to use."""
    section = unbound_section()
    blocks = re.findall(r"```conf\n(.*?)```", section, re.S)
    assert blocks, "the Unbound instructions carry no copy-pasteable conf snippet"
    return "\n".join(blocks)


def module_config_modules() -> list[str]:
    """Return the module names in the snippet's ``module-config`` value."""
    match = re.search(r'module-config:\s*"([^"]+)"', config_block())
    assert match, "the snippet sets no module-config, so RPZ cannot work"
    return match.group(1).split()


def test_the_unbound_instructions_require_the_respip_module():
    assert "respip" in module_config_modules(), (
        "module-config must name respip; without it Unbound refuses to start and "
        "the operator sees a resolver that answers nothing"
    )


@pytest.mark.parametrize("token", ["respip", "validator", "iterator"])
def test_the_module_config_is_a_valid_unbound_module_chain(token):
    """respip has to sit in a real chain; alone it is not a working resolver."""
    assert token in module_config_modules()


def test_the_unbound_instructions_explain_why_respip_is_required():
    section = flat(unbound_section())
    assert "unbound-checkconf" in section, (
        "the instructions must say checkconf passes anyway, which is why the "
        "misconfiguration is easy to miss"
    )
    assert "RPZ requires the respip module" in section, (
        "the instructions must quote the actual failure the operator will meet"
    )
    assert "syslog" in section, "the instructions must say where that failure goes"


def test_the_instructions_point_at_the_module_init_line():
    """The daemon log is the only reliable check; checkconf passes either way."""
    assert "init module 0: respip" in unbound_section(), (
        "the operator needs the log line that proves respip really loaded"
    )


def test_the_unbound_snippet_wires_a_published_zonefile():
    block = config_block()
    rpz_clause = re.search(r"^\s*rpz:\n((?:\s+\S.*\n)+)", block, re.M)
    assert rpz_clause, "the snippet has no rpz: clause, so it loads no zone"
    clause = rpz_clause.group(1)
    assert re.search(r"^\s+name:\s*\S+", clause, re.M), "the rpz: clause needs a name"
    zonefile = re.search(r'^\s+zonefile:\s*"([^"]+)"', clause, re.M)
    assert zonefile, "the rpz: clause needs a zonefile path"
    assert zonefile.group(1).endswith(".rpz"), (
        "the example zonefile should keep the .rpz suffix the feeds ship with"
    )


def test_the_unbound_instructions_say_how_to_confirm_the_feed_is_live():
    section = unbound_section()
    assert "NXDOMAIN" in section, "the operator needs the expected blocked answer"
    assert "NOERROR" in section, (
        "an allow check is what separates 'blocking' from 'resolver is broken'"
    )


def test_a_zone_that_looks_loaded_but_does_nothing_is_named():
    section = flat(unbound_section())
    assert re.search(r"nothing is blocked|answers nothing", section), (
        "name the symptom operators actually report, so they find this section"
    )


def test_the_old_three_step_unbound_shortcut_is_gone():
    """The old shortcut had no module-config, no zonefile and no verification."""
    assert "Include it from your RPZ config" not in README.read_text(encoding="utf-8")
