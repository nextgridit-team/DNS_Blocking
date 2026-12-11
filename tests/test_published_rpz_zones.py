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
"""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

MAX_WIRE = generator.MAX_RPZ_NAME_WIRE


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


def test_the_wire_length_helper_matches_a_hand_counted_name():
    # 3 + 7 labels plus a length byte each, plus the root byte.
    assert generator.wire_name_length("www.example.com") == 1 + 3 + 1 + 7 + 1 + 3 + 1
