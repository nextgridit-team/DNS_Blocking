"""Published RPZ zones must be loadable by a real resolver.

Measured on 2026-12-11: three published zone files (`rpz/categories/phishing.rpz`,
`rpz/lists/phishing/phishing_army.rpz`, `rpz/recommended/security.rpz`) each
carried one owner name 251 wire bytes long. RPZ owners are written without a
trailing dot, so Unbound appends the zone origin -- 265 bytes inside a zone
called `phishing.rpz`, past the 255-byte DNS limit. `unbound-checkconf` refused
the whole zone ("Domainname length overflow"), which costs a subscriber every
entry in that file, not just the one name.

These cases hold the fix: the generator drops the name and says so in the file
header, and no published zone may reintroduce one.

The first fix capped owners at 240 wire bytes, chosen without the origin, and
that is still too long: an owner of ``n`` bytes becomes ``n - 1 + len(origin)``
once the documented ``dnsb-security.rpz.`` origin is appended, so 237 is the
largest owner that loads and 238 is rejected. Measured with Unbound 1.22, and
one name of 239 wire bytes survived the 240 cap in each of the three phishing
zone files -- every subscriber following the README got a zone Unbound refuses
to load. The budget is now derived from the documented origin instead of being
picked, and the boundary is pinned on both sides.
"""

from pathlib import Path
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

MAX_WIRE = generator.MAX_RPZ_NAME_WIRE

#: unbound-checkconf lives outside PATH in the distribution image.
_CHECKCONF = "/opt/unbound/sbin/unbound-checkconf"


def _docker_daemon_answers() -> bool:
    """Does a Docker *daemon* answer, not merely does a ``docker`` binary exist.

    The Nexus publish runner ships the CLI and no socket; checking ``which
    docker`` said yes there and the resulting ``docker run`` failures read as
    seventeen unloadable zones.
    """
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        text=True,
    )
    return probe.returncode == 0 and bool(probe.stdout.strip())


def _published_zones():
    return sorted(p for p in (REPO_ROOT / "rpz").rglob("*.rpz"))


def _owner_names(path: Path):
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "#;@$":
            continue
        yield stripped.split()[0].rstrip(".")


def test_no_published_rpz_zone_can_overflow_a_zone_origin():
    offenders = []
    for path in _published_zones():
        for name in _owner_names(path):
            length = generator.wire_name_length(name)
            if length > MAX_WIRE:
                offenders.append((str(path.relative_to(REPO_ROOT)), name[:60], length))
    assert not offenders, (
        "these published RPZ owner names cannot survive the zone origin and make "
        f"the whole zone unloadable: {offenders[:3]}"
    )


def test_the_generator_drops_a_name_that_cannot_survive_the_zone_origin(tmp_path):
    too_long = "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + "." + "d" * 60 + ".example"
    assert generator.wire_name_length(too_long) > MAX_WIRE
    out = tmp_path / "zone.rpz"
    count, _ = generator.write_rpz_file(
        out, {"blocks.example", too_long}, header="; Synthetic\n; Format: RPZ",
        preserve_subdomains=True,
    )
    text = out.read_text(encoding="utf-8")
    assert "blocks.example CNAME ." in text
    assert too_long not in text, "the unencodable name was published anyway"
    assert "Dropped: 1 name(s) too long" in text, (
        "the file does not tell the subscriber that an entry was dropped"
    )
    assert count == 1, f"returned count says {count}, but only one name was written"


def test_the_generator_keeps_every_name_that_fits(tmp_path):
    out = tmp_path / "zone.rpz"
    generator.write_rpz_file(out, {"blocks.example"}, header="; Synthetic")
    text = out.read_text(encoding="utf-8")
    assert "Dropped:" not in text, (
        "a zone with nothing dropped still claims a drop, which trains readers to ignore the line"
    )


def _name_of_wire_length(target: int) -> str:
    """A label chain whose wire length is exactly ``target`` bytes."""
    labels, remaining = [], target - 1
    while remaining:
        take = min(63, remaining - 1) if remaining > 1 else 1
        labels.append("a" * take)
        remaining -= take + 1
    assert generator.wire_name_length(".".join(labels)) == target
    return ".".join(labels)


def test_the_budget_accounts_for_the_zone_origin_the_readme_documents():
    """A cap picked without the origin is a cap that publishes an unloadable zone."""
    origin = generator.wire_name_length(generator.RPZ_ZONE_ORIGIN)
    # An owner is relative, so it replaces the origin's root byte with itself.
    assert origin + generator.MAX_RPZ_NAME_WIRE - 1 == 255, (
        f"an owner at the {generator.MAX_RPZ_NAME_WIRE}-byte budget plus the "
        f"{origin}-byte origin is not a 255-byte DNS name"
    )
    assert generator.MAX_RPZ_NAME_WIRE < 240, (
        "240 was the first fix and it still overflowed inside dnsb-security.rpz."
    )


def test_the_budget_is_the_largest_owner_a_zone_can_carry(tmp_path):
    at_budget = _name_of_wire_length(generator.MAX_RPZ_NAME_WIRE)
    over = _name_of_wire_length(generator.MAX_RPZ_NAME_WIRE + 1)

    out = tmp_path / "zone.rpz"
    count, _ = generator.write_rpz_file(
        out, {at_budget, over}, header="; Synthetic", preserve_subdomains=True
    )

    text = out.read_text(encoding="utf-8")
    assert at_budget in text, "the largest owner that fits was dropped"
    assert over not in text, "an owner that overflows the origin was published"
    assert "Dropped: 1 name(s) too long" in text
    assert count == 1


#: Docker-dependent case: the publish job runs on the Nexus runner, which has no
#: Docker daemon on purpose (nothing to escape into), so `update.yml` excludes
#: this marker and `ci.yml` on ubuntu-latest runs it. The arithmetic case above
#: is the guard that runs everywhere.
@pytest.mark.docker
def test_every_published_zone_loads_inside_the_documented_origin():
    """Hand the published bytes to Unbound under the zone name the README gives.

    Skipped where no Docker daemon answers -- a CLI without a daemon is the
    Nexus runner's actual shape, and a skip there says so instead of failing the
    publish. Asking this question is still required: `ci.yml` runs the marker.
    """
    import subprocess
    import tempfile

    if not _docker_daemon_answers():
        pytest.skip("no reachable Docker daemon here; ci.yml on ubuntu-latest runs this")

    failing = []
    for path in _published_zones():
        conf = (
            'server:\n  module-config: "respip iterator"\n'
            "  do-not-query-localhost: no\n"
            f"rpz:\n  name: {generator.RPZ_ZONE_ORIGIN}.\n  zonefile: /x/zone.rpz\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            conf_path = Path(tmp) / "u.conf"
            conf_path.write_text(conf, encoding="utf-8")
            result = subprocess.run(
                [
                    "docker", "run", "--rm",
                    "-v", f"{path}:/x/zone.rpz:ro",
                    "-v", f"{conf_path}:/x/u.conf:ro",
                    "--entrypoint", _CHECKCONF, "mvance/unbound:1.22.0", "/x/u.conf",
                ],
                capture_output=True, text=True,
            )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()[:1]
            failing.append((str(path.relative_to(REPO_ROOT)), detail))
    assert not failing, (
        "Unbound refuses these published zones under the documented origin, so a "
        f"subscriber gets nothing from them: {failing}"
    )


def test_the_wire_length_helper_matches_a_hand_counted_name():
    # 3 + 7 labels plus a length byte each, plus the root byte.
    assert generator.wire_name_length("www.example.com") == 1 + 3 + 1 + 7 + 1 + 3 + 1


def test_the_rpz_readme_tells_the_operator_their_own_zone_name_counts():
    """The 237 budget is only true for the name we document.

    Measured with Unbound 1.22: an owner of 237 wire bytes loads inside
    ``dnsb-security.rpz.`` (19 wire bytes) and is refused inside
    ``blocks.corp.internal.`` (22), where the last loadable owner is 234 -- the
    rule is ``owner + zone name <= 255``, not "237 is safe". So the tree README
    has to name the limit, the documented origin, and the operator's own choice,
    or a subscriber who renames the zone follows a rule that no longer holds.
    """
    readme = (REPO_ROOT / "rpz/README.md").read_text(encoding="utf-8")

    assert "255" in readme, "the README must state the DNS name limit"
    assert generator.RPZ_ZONE_ORIGIN in readme, (
        "the README must name the zone origin the budget is measured against"
    )
    assert "237" in readme, (
        "the README must state the largest owner the documented origin leaves room for"
    )
    assert "Domainname length overflow" in readme, (
        "the README must show the failure the operator will actually see"
    )


def test_the_documented_rule_survives_the_next_publish():
    """The README is generated, so the note must live in the profile template.

    A note edited only into ``rpz/README.md`` is deleted by the next publish, and
    nothing fails in between.
    """
    notes = generator.OUTPUT_PROFILES["rpz"]["format_notes"]
    note = [n for n in notes if "Zone name counts" in n or "zone name counts" in n]
    assert note, "the rpz profile template lost the zone-name note"
    normalized = " ".join(note[0].split())
    assert normalized in " ".join((REPO_ROOT / "rpz/README.md").read_text(encoding="utf-8").split()), (
        "the committed README no longer carries the template note verbatim, so the "
        "next publish will silently change the page the operator reads"
    )
