"""Every published list makes a promise in its own header. Pin the promise to the bytes.

The hosts-format header said ``blocks all subdomains`` for 1,403 shipped files. It
was false, and it was false in the direction that matters: a subscriber chooses a
list because of it, and a name they were promised is covered resolves normally.

Measured on a disposable dnsmasq (2.93, loopback only, no network) with a
synthetic hosts file in exactly the shipped format::

    example.com            0.0.0.0        [NOERROR]   # listed -> blocked
    www.example.com        198.51.100.9   [NOERROR]   # upstream answer, not blocked
    deep.sub.example.com   198.51.100.9   [NOERROR]   # upstream answer, not blocked

A hosts entry is an exact-name record. dnsmasq (and the Pi-hole FTL that wraps it)
answers the listed name and asks upstream for everything below it. Wildcard
coverage is real, but it lives in the RPZ outputs, which encode it as
``*.domain CNAME .`` -- and those already said ``registrable domains plus
wildcard subdomains``, which is true.

So the fix was not to soften the wording but to stop promising the thing this
format cannot deliver, and to make the RPZ labels prove themselves instead.
"""

from pathlib import Path
import re
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

HOSTS_LABEL = re.compile(r"^# Format: Hosts file", re.M)
RPZ_LABEL = re.compile(r"^; Format: RPZ(?P<rest>.*)$", re.M)
WILDCARD_RECORD = re.compile(r"^\*\.\S+ CNAME \.$", re.M)


def emitted_hosts_labels():
    """The only two hosts-format labels the generator can emit."""
    return {
        generator.format_output_label("hosts", False),
        generator.format_output_label("hosts", True),
    }


def published_hosts_files():
    for tree in ("services", "security"):
        for path in sorted((REPO_ROOT / tree).rglob("*.txt")):
            head = path.read_text(encoding="utf-8", errors="replace")[:2000]
            if HOSTS_LABEL.search(head):
                yield path, head


def test_the_hosts_label_does_not_promise_subdomain_coverage():
    """The label may describe the format; it may not promise wildcard matching."""
    label = generator.format_output_label("hosts", False)
    assert "blocks all subdomains" not in label
    assert "subdomains only where listed" in label


def test_the_preserved_hostname_label_is_unchanged():
    assert generator.format_output_label("hosts", True) == (
        "# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved"
    )


def test_the_rpz_labels_still_describe_wildcard_coverage():
    """Wildcard coverage stays in the RPZ outputs; the label there is unchanged."""
    assert generator.format_output_label("rpz", False).strip() == (
        "; Format: RPZ (registrable domains plus wildcard subdomains)"
    )
    assert generator.format_output_label("rpz", True).strip() == (
        "; Format: RPZ (exact hostnames preserved)"
    )


def test_every_published_hosts_list_carries_a_label_the_generator_emits():
    """A label the generator no longer emits is a promise nobody maintains.

    This is the guard for the change itself: 1,403 files said ``blocks all
    subdomains`` long after it stopped being true, and no test noticed because
    each file was individually well-formed.
    """
    allowed = emitted_hosts_labels()
    assert len(allowed) == 2, "the generator gained a label; update this test's expectation"
    stale = []
    checked = 0
    for path, head in published_hosts_files():
        label = next(
            (line.strip() for line in head.splitlines() if line.startswith("# Format: Hosts file")),
            None,
        )
        if label is None:
            continue
        checked += 1
        if label not in allowed:
            stale.append(f"{path.relative_to(REPO_ROOT)}: {label}")
    assert checked > 1000, f"only {checked} hosts-format files found; the scan is not looking"
    assert not stale, (
        "a published list carries a format label the generator no longer emits "
        "(regenerate or fix the file): " + "; ".join(stale[:5])
    )


def test_no_published_file_promises_subdomain_blocking():
    """Named separately from the label check so a reworded promise is still caught."""
    offenders = [
        str(path.relative_to(REPO_ROOT))
        for path, head in published_hosts_files()
        if "blocks all subdomains" in head
    ]
    assert not offenders, "hosts-format files still promise wildcard coverage: " + "; ".join(
        offenders[:5]
    )


@pytest.mark.parametrize("path", sorted((REPO_ROOT / "rpz").rglob("*.rpz")), ids=lambda p: p.name)
def test_an_rpz_wildcard_claim_is_backed_by_wildcard_records(path):
    """If an RPZ file says it carries wildcards, the file must carry them."""
    text = path.read_text(encoding="utf-8", errors="replace")
    claims = {match.group("rest").strip() for match in RPZ_LABEL.finditer(text)}
    if any("wildcard subdomains" in claim for claim in claims):
        assert WILDCARD_RECORD.search(text), (
            f"{path.relative_to(REPO_ROOT)} claims wildcard subdomains but has no "
            "'*.domain CNAME .' record"
        )
    if any("exact hostnames preserved" in claim for claim in claims):
        assert not WILDCARD_RECORD.search(text), (
            f"{path.relative_to(REPO_ROOT)} claims exact hostnames but ships wildcard records"
        )


# --- the writer, not just the shipped files ---------------------------------
#
# The label a file carries is a promise about what the writer emits. Both of the
# RPZ labels are live code paths, and today every shipped RPZ is the exact-host
# one, so nothing would notice if the wildcard branch broke. These cases call the
# writers directly with synthetic inputs and assert the bytes each label promises.


def _written(tmp_path, func, label, **kwargs):
    path = tmp_path / "out"
    func(path, {"example.com", "tracker.test", "www.example.com"}, header=label, **kwargs)
    return path.read_text(encoding="utf-8")


def test_a_hosts_file_writes_exact_records_and_cannot_express_a_wildcard(tmp_path):
    """A hosts list is the reason the old promise was false: there is no wildcard here."""
    text = _written(tmp_path, generator.write_domain_file, generator.format_output_label("hosts", False))
    records = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert records == ["0.0.0.0 example.com", "0.0.0.0 tracker.test"], records
    assert not any("*" in line for line in records), "a hosts record gained a wildcard"


def test_the_registrable_rpz_writer_emits_the_wildcard_rule_it_advertises(tmp_path):
    text = _written(tmp_path, generator.write_rpz_file, generator.format_output_label("rpz", False))
    assert "example.com CNAME ." in text
    assert "*.example.com CNAME ." in text
    assert "*.tracker.test CNAME ." in text
    # www.example.com collapses into example.com, which is why the wildcard matters.
    assert "www.example.com CNAME ." not in text
    assert "; Format: RPZ (registrable domains plus wildcard subdomains)" in text


def test_the_exact_hostname_rpz_writer_emits_no_wildcard_and_keeps_hosts(tmp_path):
    text = _written(tmp_path, generator.write_rpz_file, generator.format_output_label("rpz", True), preserve_subdomains=True)
    assert "www.example.com CNAME ." in text
    assert not [line for line in text.splitlines() if line.startswith("*.")]
    assert "; Format: RPZ (exact hostnames preserved)" in text


def test_an_rpz_zone_has_the_records_a_secondary_needs(tmp_path):
    """$TTL, an SOA and an NS, and a serial that moves between writes."""
    path = tmp_path / "one.rpz"
    generator.write_rpz_file(path, {"example.com"}, header="; x", preserve_subdomains=False)
    first = path.read_text(encoding="utf-8")
    assert first.startswith("; x")
    assert "$TTL 300" in first
    assert re.search(r"^@ 300 IN SOA localhost\. root\.localhost\. \d+ 3600 900 1209600 300$", first, re.M)
    assert "@ 300 IN NS localhost." in first
    serial_one = int(re.search(r"root\.localhost\. (\d+) ", first).group(1))

    second_path = tmp_path / "two.rpz"
    generator.write_rpz_file(second_path, {"tracker.test"}, header="; x", preserve_subdomains=False)
    serial_two = int(re.search(r"root\.localhost\. (\d+) ", second_path.read_text(encoding="utf-8")).group(1))
    assert serial_two > serial_one, (
        "two zones written in the same second share a serial, so a secondary would not "
        "reload the second one"
    )
