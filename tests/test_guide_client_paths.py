"""The guide's client instructions must match the screens current clients ship.

A setup guide ages from the outside: the repo can stay perfectly consistent while
the menu path it tells people to click was renamed two versions ago. That happened
here - the guide said Pi-hole `Settings` -> `Blocklists`, which is the v5 screen;
Pi-hole v6 renamed it to `Settings` -> `Lists` (add the address, type *Blocking*,
then `Tools` -> `Update Gravity` or `pihole -g`), and v5 users now need
`Group Management` -> `Adlists`.

These cases pin the current path and keep the old one only where it is explained as
history. They cannot detect the *next* rename - no test can, that needs a human
reading release notes - but they stop the wording drifting back by accident, and
they keep the escape hatch for readers on the older release.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"


def readme() -> str:
    return README.read_text(encoding="utf-8")


def flat() -> str:
    return " ".join(readme().split())


def test_the_quick_start_uses_the_pihole_v6_screen():
    text = flat()
    quick_start = text.split("## Quick Start", 1)[1].split("## Expected First Result", 1)[0]
    assert "`Settings` → `Lists`" in quick_start, (
        "the quick start's own steps no longer point at Pi-hole v6's Lists screen"
    )
    assert "`Group Management` → `Adlists`" in quick_start, (
        "the quick start drops the v5 screen that readers may still see"
    )


def test_the_stale_v5_instruction_survives_only_as_history():
    """`Settings` -> `Blocklists` may appear, but only in the snapshot note."""
    stale = "`Settings` → `Blocklists`"
    lines = readme().splitlines()
    hits = [i for i, line in enumerate(lines) if stale in line]
    assert hits, "the snapshot note no longer names the label the recording shows"
    for i in hits:
        context = " ".join(lines[max(0, i - 3) : i + 4]).lower()
        assert "renamed" in context or "snapshot" in context or "clip" in context, (
            f"`Settings` -> `Blocklists` is presented as an instruction, not history: {lines[i].strip()}"
        )


def test_the_gravity_step_names_both_ways_to_run_it():
    text = flat()
    assert "Update Gravity" in text, "the guide no longer names the GUI gravity update"
    assert "pihole -g" in text, "the guide no longer names the CLI gravity update"


def test_the_snapshot_note_covers_menu_paths_not_only_the_header():
    """The clip predates the rename, so the note has to say the labels are historical."""
    text = flat()
    assert "menu paths are a snapshot" in text, "the snapshot note does not cover the on-screen menu paths"
    assert re.search(r"renamed to `Settings` → `Lists`", text), "the note does not name the rename"


def test_every_client_named_in_the_quick_start_has_a_path():
    """A client row without an instruction is a dead end for the operator."""
    text = flat()
    for client, marker in (
        ("Pi-hole", "`Settings` → `Lists`"),
        ("AdGuard Home", "`DNS blocklists`"),
        ("Unbound", "`rpz:`"),
    ):
        assert marker in text, f"{client} lost its instruction ({marker})"


def test_the_unbound_section_names_the_module_that_makes_rpz_load():
    """A default `module-config` has no `respip`, and Unbound exits with a fatal error.

    Measured on 1.22.0: `module-config: "iterator"` plus an `rpz:` clause gives
    `fatal error: RPZ requires the respip module` and exit status 1. The guide has to
    name the setting, quote the real error, and put `respip` first.
    """
    text = flat()
    assert "respip" in text, "the Unbound section does not mention the respip module"
    assert "`respip` goes first" in text, "the guide does not say where respip belongs in module-config"
    assert "RPZ requires the respip module" in text, "the guide does not quote the failure an operator will see"
    assert 'module-config: "respip validator iterator"' in text, "the guide has no complete module-config line"


def test_the_unbound_section_quotes_the_error_unbound_actually_prints():
    """The old quote was from another version; a wrong error sends people down the wrong trail."""
    text = flat()
    assert "auth_zones could not be setup" in text, "the hosts-as-zone failure is quoted wrongly"
    assert "Could not setup authority zones" not in text, "the stale 1.2x error text is back"
    assert "Syntax error, could not parse the RR's type" in text, "the parse failure is no longer quoted"


def test_the_unbound_section_says_what_a_wrong_result_means():
    """NOERROR for a listed name is the silent failure mode; the guide has to name it."""
    text = flat()
    assert "the zone never loaded" in text, "the guide does not diagnose a NOERROR answer for a listed name"


def test_the_guide_explains_a_frozen_feed_to_the_subscriber():
    """A retained feed keeps its bytes and stops changing; the badge does not show it.

    This is the one failure a subscriber actually meets: one source dies, the daily
    build keeps running, their file silently stops advancing. The guide has to say
    what that looks like *with an artifact that exists today*, and name the
    unshipped per-feed page only as pending.
    """
    text = flat()
    for phrase in (
        "When One Feed Stops Updating",
        "last good bytes",
        "`Generated:` line",
        "`quality_report.json`",
        "`unavailable_sources`",
    ):
        assert phrase in text, f"the guide no longer explains frozen feeds ({phrase} missing)"
    assert "](feed_inventory.json)" in text, (
        "the guide names the inventory but does not link the file #65 now ships"
    )
    for field in ("`age_days`", "`freshness`", "`status`", "`summary`"):
        assert field in text, f"the guide does not name the inventory field {field}"
    assert "in review as #68 and #90" in text, (
        "the guide does not separate the shipped inventory from the page and alarm still in review"
    )


def test_the_guide_does_not_promise_the_badge_tracks_every_file():
    """The badge is the newest build; treating it as per-file status is the trap."""
    text = flat()
    assert "does not mean your file moved" in text, "the guide does not separate the badge from a per-file timestamp"
    lowered = text.lower()
    assert "compare *your* file's" in lowered or "compare your own file's" in lowered, (
        "the guide does not tell the reader which timestamp to compare"
    )


def test_frozen_feed_status_files_are_named_without_a_dead_link():
    """`FEED_STATUS.md` arrives with the release; naming it is fine, linking is not.

    A relative link to a file that is not in the tree is a 404 for the reader, and the
    guide is merged independently of the docs PRs.
    """
    text = readme()
    assert "FEED_STATUS.md" in text
    assert "](FEED_STATUS.md)" not in text, "the guide links a status file that may not be on main yet"
    assert "](feed_inventory.json)" in text, "the guide does not link the inventory that is on main"


def test_the_guide_names_every_feed_outcome_an_operator_will_meet():
    """The tracker asks for fresh, retained, quarantined and retired to be distinguished.

    An operator reading a support thread or the status page meets words the inventory
    does not use as statuses, so the guide has to map them.
    """
    text = flat().lower()
    for outcome in ("**fresh**", "**retained**", "**quarantined**", "**retired**"):
        assert outcome in text, f"the guide never names the {outcome.strip('*')} outcome"


def test_the_guide_does_not_confuse_a_retained_feed_with_a_refused_build():
    """These are the two states a subscriber can be in, and they behave differently.

    Retained: that one file keeps its last good bytes and keeps serving. Quarantined:
    nothing is published at all, so every URL keeps serving the previous build.
    """
    text = flat()
    assert "no new build appears at all" in text, (
        "the guide does not say that a quarantined build publishes nothing"
    )
    assert "last good bytes" in text and "whole build was" in text
    assert "410" in text, "the guide does not name the permanent-4xx case that looks retained"


def test_the_guide_lists_all_four_feed_states():
    """A partial list invites the reader to treat a missing build as a fresh one."""
    text = flat()
    for state in ("**Fresh**", "**Retained**", "**Quarantined**", "**Retired**"):
        assert state in text, f"the guide never names the feed state {state}"


def test_the_guide_gives_every_client_a_way_to_unblock_one_name():
    """A false positive is the one support question a subscriber asks on day one.

    Each client needs its own recipe: an allow entry for Pi-hole, an `@@` rule for
    AdGuard Home, an rpz-passthru record for Unbound. Without them the only advice a
    reader has is to drop the subscription.
    """
    text = flat()
    section = text.split("## If A Block Breaks Something", 1)[1].split("## Request a Domain Addition", 1)[0]
    assert "pihole allow" in section, "Pi-hole has no exception recipe"
    assert "@@||example.com^" in section, "AdGuard Home has no exception rule"
    assert "rpz-passthru" in section, "Unbound has no exception record"
    assert "Custom filtering rules" in section, "the AdGuard rule has no screen to live on"


def test_the_exception_advice_does_not_ask_the_reader_to_edit_the_subscription():
    """Local exceptions are the point: the subscription must stay untouched.

    The measured Unbound recipe is a *second* rpz zone precisely so the subscribed
    file keeps its stable URL.
    """
    text = flat()
    section = text.split("## If A Block Breaks Something", 1)[1].split("## Request a Domain Addition", 1)[0]
    assert "subscription stays" in section
    assert "second `rpz:` clause" in section, "the Unbound exception does not say to load it beside the subscription"
    assert "NXDOMAIN" in section, "the measured outcome of the exception is not stated"


def test_the_guide_names_the_repo_side_correction_paths():
    """Unblocking locally is half the answer; the list should stop being wrong."""
    text = flat()
    section = text.split("## If A Block Breaks Something", 1)[1].split("## Request a Domain Addition", 1)[0]
    assert "exclude_exact" in section and "exclude_suffix" in section
    assert "custom_domains.json" in section
    assert "third-party feed" in section, "the guide does not say where an upstream entry has to be fixed"


def test_the_guide_never_asserts_the_subdomain_claim_this_release_retracts():
    """The guide quotes the shipped header, then must refute it, not repeat it.

    dnsmasq 2.93 answers the listed name with 0.0.0.0 and still resolves www./deep
    subdomains upstream, so "blocks all subdomains" is wrong in every shipped hosts
    file. The guide may quote the line the build actually wrote — the previous
    version quoted a header that only exists on an unmerged branch — but only
    beside the correction, and it must not point at a PR that does not exist
    (#91 was auto-closed unmerged when its base branch was deleted).
    """
    text = readme()
    assert "blocks all subdomains" in text, "the guide no longer quotes the shipped header"
    assert "#91" not in text, "the guide points at #91, which is closed and was never merged"
    flat_text = " ".join(flat().split())
    for phrase in ("looser than what a hosts", "overstates", "never a wildcard", "still resolves"):
        assert phrase in flat_text, (
            f"the guide quotes the header without the correction ({phrase!r} missing)"
        )


def test_the_guide_does_not_sell_rpz_files_as_wildcard_coverage():
    """Measured: all 21 shipped `.rpz` files are exact-name only.

    Each header reads `; Format: RPZ (exact hostnames preserved)` and the body is
    one `<name> CNAME .` line per hostname; `grep -rh '*' --include=*.rpz .` finds
    no wildcard record. The guide used to tell readers to "take an RPZ file
    instead" for whole-domain coverage, which would leave them no more covered
    than the hosts file they replaced.
    """
    text = flat()
    assert "`*.domain CNAME .`" not in text, "the guide tells readers RPZ files carry wildcard records"
    assert "exact hostnames preserved" in text, "the guide does not quote the shipped RPZ header"
    assert "take an RPZ file\ninstead" not in readme(), "the guide still recommends RPZ for wildcard coverage"
