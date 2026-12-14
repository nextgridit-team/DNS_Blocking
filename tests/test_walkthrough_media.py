"""The guide's media claims are checked against the bytes that ship with it.

The README describes the walkthrough in specifics - 21 seconds, 1024x600, H.264,
56 KB, "silent by design". Those are the kind of sentence that stays true until
somebody re-records the clip and forgets to edit the prose, or edits the prose and
leaves the clip. A subscriber who clicks a 21-second promise and gets a 4-minute
video has been told something false by us, so the claims are pinned here.

The probe is a small MP4 box walker rather than `ffprobe` so the check runs
everywhere (CI images do not all carry ffmpeg) and so a broken recording fails the
same way on every machine.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MEDIA = REPO_ROOT / "docs" / "media"
VIDEO = MEDIA / "walkthrough.mp4"
POSTER = MEDIA / "walkthrough-poster.png"
DIAGRAM = MEDIA / "subscription-flow.svg"
README = REPO_ROOT / "README.md"


def _boxes(blob: bytes, start: int, end: int):
    """Yield (type, payload_start, box_end) for the boxes in blob[start:end]."""
    cursor = start
    while cursor + 8 <= end:
        size = struct.unpack(">I", blob[cursor : cursor + 4])[0]
        kind = blob[cursor + 4 : cursor + 8]
        header = 8
        if size == 1:
            size = struct.unpack(">Q", blob[cursor + 8 : cursor + 16])[0]
            header = 16
        elif size == 0:
            size = end - cursor
        if size < header:
            return
        yield kind, cursor + header, cursor + size
        cursor += size


def _child(blob: bytes, start: int, end: int, wanted: bytes):
    for kind, payload, box_end in _boxes(blob, start, end):
        if kind == wanted:
            return payload, box_end
    return None


def _sample_format(blob: bytes, mdia: tuple) -> str:
    """Return the sample entry fourcc from stsd (e.g. ``avc1``, ``vp09``, ``hvc1``)."""
    minf = _child(blob, mdia[0], mdia[1], b"minf")
    assert minf, "mdia without minf"
    stbl = _child(blob, minf[0], minf[1], b"stbl")
    assert stbl, "minf without stbl"
    stsd = _child(blob, stbl[0], stbl[1], b"stsd")
    assert stsd, "stbl without stsd - the video has no sample description"
    payload = stsd[0] + 8  # version/flags (4) + entry_count (4)
    assert payload + 8 <= stsd[1], "stsd has no sample entry"
    return blob[payload + 4 : payload + 8].decode("latin-1")


def probe(path: Path) -> dict:
    """Return {'tracks': [handler, ...], 'duration': float, 'width': int, 'height': int}."""
    blob = path.read_bytes()
    moov = _child(blob, 0, len(blob), b"moov")
    assert moov, f"{path.name} has no moov box - not a playable MP4"

    mvhd = _child(blob, moov[0], moov[1], b"mvhd")
    assert mvhd, f"{path.name} has no mvhd box"
    start, end = mvhd
    version = blob[start]
    if version == 1:
        timescale = struct.unpack(">I", blob[start + 20 : start + 24])[0]
        duration = struct.unpack(">Q", blob[start + 24 : start + 32])[0]
    else:
        timescale = struct.unpack(">I", blob[start + 12 : start + 16])[0]
        duration = struct.unpack(">I", blob[start + 16 : start + 20])[0]

    tracks, width, height, codecs = [], 0, 0, []
    for kind, payload, box_end in _boxes(blob, moov[0], moov[1]):
        if kind != b"trak":
            continue
        mdia = _child(blob, payload, box_end, b"mdia")
        assert mdia, "trak without mdia"
        hdlr = _child(blob, mdia[0], mdia[1], b"hdlr")
        assert hdlr, "mdia without hdlr"
        handler = blob[hdlr[0] + 8 : hdlr[0] + 12].decode("latin-1")
        tracks.append(handler)
        if handler == "vide":
            codecs.append(_sample_format(blob, mdia))
        tkhd = _child(blob, payload, box_end, b"tkhd")
        if tkhd and tkhd[0] < tkhd[1]:
            w_off = tkhd[0] + (88 if blob[tkhd[0]] == 1 else 76)
            if w_off + 8 <= tkhd[1]:
                width = struct.unpack(">I", blob[w_off : w_off + 4])[0] >> 16
                height = struct.unpack(">I", blob[w_off + 4 : w_off + 8])[0] >> 16

    return {
        "tracks": tracks,
        "codecs": codecs,
        "duration": duration / timescale if timescale else 0.0,
        "width": width,
        "height": height,
    }


def readme() -> str:
    return README.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def video() -> dict:
    assert VIDEO.is_file(), "docs/media/walkthrough.mp4 is missing"
    return probe(VIDEO)


def test_the_recording_is_one_video_track_and_no_audio(video):
    """The README says "silent by design", so a stray audio track is a doc defect."""
    assert video["tracks"] == ["vide"], f"expected exactly one video track, got {video['tracks']}"


def test_the_recording_is_the_shape_the_readme_claims(video):
    assert (video["width"], video["height"]) == (1024, 600), video
    assert video["duration"] == pytest.approx(21.0, abs=0.5), video


def test_the_readme_numbers_match_the_file(video):
    text = readme()
    assert "1024×600" in text, "README no longer states the recorded resolution"
    assert re.search(r"\b21\s?s\b", text), "README no longer states the recorded length"
    assert "H.264" in text, "README no longer states the codec"
    # The prose claim is graded against the sample description, not the word.
    assert video["codecs"] == ["avc1"], (
        f"README says H.264 but the clip's sample entry is {video['codecs'] or 'unreadable'} "
        "- re-record or fix the prose"
    )

    kilobytes = round(VIDEO.stat().st_size / 1024)
    stated = re.search(r"(\d+)\s*KB", text)
    assert stated, "README no longer states the recorded file size"
    assert abs(int(stated.group(1)) - kilobytes) <= 3, (
        f"README says {stated.group(1)} KB, the file is {kilobytes} KB - update the prose or the clip"
    )


def test_the_poster_matches_the_recording():
    """A poster of the wrong size letterboxes the player before the first frame."""
    blob = POSTER.read_bytes()
    assert blob[:8] == b"\x89PNG\r\n\x1a\n", "poster is not a PNG"
    width, height = struct.unpack(">II", blob[16:24])
    assert (width, height) == (1024, 600), f"poster is {width}x{height}"
    assert POSTER.stat().st_size < 400 * 1024, "poster is large enough to slow the page"


def test_the_diagram_carries_a_text_alternative():
    """The SVG is the one artifact a screen reader can read; it has to describe itself."""
    svg = DIAGRAM.read_text(encoding="utf-8")
    assert "<svg" in svg and 'role="img"' in svg
    for tag in ("<title", "<desc"):
        assert tag in svg, f"subscription-flow.svg lost its {tag.strip('><')}"


def test_the_readme_says_the_recorded_header_wording_is_a_snapshot():
    """The clip shows one build's `# Format:` line; that line has been reworded since.

    Without this note an operator who runs `head -4` and reads a different sentence
    concludes they subscribed to the wrong feed.
    """
    flat = " ".join(readme().split())
    assert "`# Format: Hosts file" in flat, "the note must quote the shape of the header line"
    assert "snapshot" in flat, "the README does not say the recorded header is a snapshot"
    assert "reworded" in flat, "the README does not warn that the wording can change"


def test_the_diagram_speaks_for_every_client_it_lists():
    """The diagram names Pi-hole, AdGuard Home and Unbound, so no step may assume one.

    It used to say "remove the URL, run gravity once" — gravity is a Pi-hole command,
    and a reader running Unbound would look for a control that does not exist.
    """
    svg = DIAGRAM.read_text(encoding="utf-8")
    text = " ".join(re.findall(r">([^<>]+)<", svg)).lower()
    for word in ("gravity", "pihole -g", "addlist", "adlist"):
        assert word not in text, f"the diagram assumes one client's tooling: {word!r}"
    assert "refresh the client" in text, "the diagram does not say what a rollback needs from the client"


def test_the_verify_step_counts_a_subscription_of_either_format(tmp_path):
    """The card advertises hosts *and* RPZ, so its own probe has to work on both.

    The card used to print `grep -c '^0.0.0.0 ' feed.txt`, which answers 0 for
    `rpz/recommended/security.rpz` — the very subscription the same card lists for
    Unbound. The command is taken out of the SVG and run, against synthetic files,
    rather than string-matched, so a plausible-looking replacement is still graded.
    """
    import re as _re
    import shutil
    import subprocess

    grep = shutil.which("grep")
    if grep is None:
        pytest.skip("grep not installed; the card's command cannot be exercised here")

    svg = DIAGRAM.read_text(encoding="utf-8")
    command = _re.search(r"grep\s+-vcE\s+'([^']+)'\s+feed\.txt", svg)
    assert command, "the verify card no longer shows an executable grep on feed.txt"
    pattern = command.group(1)

    hosts = tmp_path / "feed.txt"
    hosts.write_text(
        "# Home Safe\n# Generated: 2026-12-13 01:50:10 UTC\n0.0.0.0 example.invalid\n"
        "0.0.0.0 tracker.invalid\n",
        encoding="utf-8",
    )
    rpz = tmp_path / "feed-rpz.txt"
    rpz.write_text(
        "; Security RPZ\n; Format: RPZ (exact hostnames preserved)\n$TTL 300\n"
        "@ 300 IN SOA localhost. root.localhost. 1 3600 900 1209600 300\n"
        "@ 300 IN NS localhost.\n\nexample.invalid CNAME .\n\ntracker.invalid CNAME .\n",
        encoding="utf-8",
    )

    counts = {}
    for path in (hosts, rpz):
        result = subprocess.run(
            [grep, "-vcE", pattern, str(path)], capture_output=True, text=True, timeout=30
        )
        assert result.returncode == 0, f"the card's command failed on {path.name}: {result.stderr}"
        counts[path.name] = int(result.stdout.strip())
    assert counts == {"feed.txt": 2, "feed-rpz.txt": 2}, (
        f"the card's verify command does not count both formats: {counts}"
    )


def test_the_note_names_the_recorded_update_step_as_pihole_only():
    """The clip's step 2 ends "then update gravity" — on a card that lists AdGuard.

    Read from the frames: `ffmpeg -i docs/media/walkthrough.mp4 -vf fps=1`, then a
    5x upscaled crop of the step-2 block shows the same heading on f06 and f10.
    "Update gravity" is Pi-hole's own term; the diagram was already changed to
    "refresh the client" for naming three clients, and the recording is the asset
    the README puts first. The note has to say whose step it is and where the other
    clients' step lives, or a reader looks for a control their client lacks.
    """
    text = readme()
    start = text.index("- The clip's step 2 heading ends")
    bullet = text[start : text.index("\n- ", start + 1)]
    flat = " ".join(bullet.split())
    assert "then update gravity" in flat, (
        "the walkthrough note no longer quotes the recorded step-2 heading"
    )
    for named in ("AdGuard", "Unbound"):
        assert named in flat, f"the note bullet does not name {named}, a client the card covers"
    assert "pihole -g" in flat, "the note does not name the Pi-hole command it means"
    assert "reload" in flat or "list refresh" in flat, (
        "the note does not say what the other clients do instead"
    )
    assert "Quick Start" in flat, "the note does not point at the written per-client step"
