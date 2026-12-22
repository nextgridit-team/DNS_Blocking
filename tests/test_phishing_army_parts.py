"""Phishing Army upstream split (#168).

Upstream (Phishing-Database/Phishing.Database) moved the ACTIVE set from a
single root file into ``phishing-domains-ACTIVE/`` with two parts plus a
manifest. These tests pin that the generator reads both parts, merges them,
never references the dead root URL, and degrades instead of emptying the list
when one part fails.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from generator import PHISHING_ARMY_URLS, collect_phishing_army  # noqa: E402

PART1_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
    "/refs/heads/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE1.adblock"
)
PART2_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
    "/refs/heads/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE2.adblock"
)
DEAD_ROOT_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
    "/refs/heads/master/phishing-domains-ACTIVE.adblock"
)

PART1_FIXTURE = (
    "! Title: Phishing.Database Blocklist\n"
    "||example-part1a.com^\n"
    "||example-part1b.com^\n"
)
PART2_FIXTURE = "||example-part2a.com^\n||example-part1a.com^\n"


def test_both_part_urls_are_configured():
    assert PART1_URL in PHISHING_ARMY_URLS
    assert PART2_URL in PHISHING_ARMY_URLS
    assert len(PHISHING_ARMY_URLS) == 2


def test_dead_root_url_is_gone():
    import generator

    source = open(generator.__file__, encoding="utf-8").read()
    assert DEAD_ROOT_URL not in source


def test_collect_merges_both_parts():
    def fetch(url):
        return PART1_FIXTURE if url == PART1_URL else PART2_FIXTURE

    failures = []
    domains, answered = collect_phishing_army(fetch, lambda u, s: failures.append((u, s)))

    assert domains == {"example-part1a.com", "example-part1b.com", "example-part2a.com"}
    assert answered == [PART1_URL, PART2_URL]
    assert failures == []


def test_collect_degrades_when_one_part_fails():
    def fetch(url):
        return PART1_FIXTURE if url == PART1_URL else None

    failures = []
    domains, answered = collect_phishing_army(fetch, lambda u, s: failures.append((u, s)))

    # Part 1 still publishes; the dead part is tagged as a source failure.
    assert domains == {"example-part1a.com", "example-part1b.com"}
    assert answered == [PART1_URL]
    assert failures == [(PART2_URL, "phishing_army")]


def test_collect_empty_only_when_every_part_fails():
    failures = []
    domains, answered = collect_phishing_army(lambda url: None, lambda u, s: failures.append((u, s)))

    assert domains == set()
    assert answered == []
    assert failures == [(PART1_URL, "phishing_army"), (PART2_URL, "phishing_army")]
