"""A false-positive report is only actionable with the file that blocks the name.

`scripts/explain_domain.py` answers that offline, and the answer decides who fixes
it: a domain the generator authored is removable in a pull request here, an
upstream entry is not. These cases pin the parsing, the matching rules that keep
`evil-example.com` from answering for `example.com`, and the routing verdict.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import explain_domain  # noqa: E402


HOSTS_FEED = """# URLhaus / malware
# Category: malware
# Generated: 2026-12-09 01:50:17 UTC
# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved

0.0.0.0 example.com
0.0.0.0 evil-example.com
"""

RPZ_FEED = """# URLhaus / malware
; Category: malware
; Generated: 2026-12-09 01:50:17 UTC

$TTL 300
@ 300 IN NS localhost.
example.com CNAME .
"""

PROFILE_FEED = """# Family
# Generated: 2026-12-09 01:50:17 UTC

0.0.0.0 example.com
"""

HARDENING_FEED = """# Alpha Brand Impersonation Hardening
# Category: brand_impersonation
# Generated: 2026-12-08 15:20:01 UTC
# Seed domains: alpha.example

0.0.0.0 alpha-example.net
"""


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def feed_tree(tmp_path):
    write(tmp_path, "services/lists/malware/urlhaus.txt", HOSTS_FEED)
    write(tmp_path, "security/lists/malware/urlhaus.txt", HOSTS_FEED)
    write(tmp_path, "rpz/lists/malware/urlhaus.rpz", RPZ_FEED)
    write(tmp_path, "services/recommended/family.txt", PROFILE_FEED)
    write(tmp_path, "hardening/lists/brand_impersonation/alpha.txt", HARDENING_FEED)
    write(
        tmp_path,
        "scripts/custom_domains.json",
        json.dumps({"demo_service": {"category": "demo", "name": "Demo", "domains": ["example.com"]}}),
    )
    return tmp_path


def feeds(answer):
    return sorted(hit.feed for hit in answer.hits)


def test_every_layer_that_carries_the_name_is_reported(feed_tree):
    answer = explain_domain.explain("example.com", root=feed_tree)
    assert feeds(answer) == [
        "rpz/lists/malware/urlhaus.rpz",
        "security/lists/malware/urlhaus.txt",
        "services/lists/malware/urlhaus.txt",
        "services/recommended/family.txt",
    ]
    kinds = {hit.feed: hit.kind for hit in answer.hits}
    assert kinds["rpz/lists/malware/urlhaus.rpz"] == "rpz"
    assert kinds["services/recommended/family.txt"] == "hosts"


def test_a_lookalike_domain_never_answers_for_the_name(feed_tree):
    """`evil-example.com` contains `example.com`; a substring search would lie."""
    answer = explain_domain.explain("example.com", root=feed_tree)
    assert not any("evil-example.com" in hit.line for hit in answer.hits)


def test_the_feed_title_and_category_come_from_the_feed_itself(feed_tree):
    answer = explain_domain.explain("example.com", root=feed_tree)
    by_feed = {hit.feed: hit for hit in answer.hits}
    assert by_feed["services/lists/malware/urlhaus.txt"].title == "URLhaus / malware"
    assert by_feed["services/lists/malware/urlhaus.txt"].category == "malware"
    assert by_feed["services/recommended/family.txt"].title == "Family"


def test_a_subdomain_report_is_answered_by_its_parent_and_says_so(feed_tree):
    answer = explain_domain.explain("www.example.com", root=feed_tree)
    assert answer.hits, "blocking is by registrable domain; the parent entry applies"
    assert {hit.matched_via for hit in answer.hits} == {"parent example.com"}
    assert "via parent example.com" in explain_domain.render(answer, None)


def test_a_pathological_paste_is_normalised(feed_tree):
    answer = explain_domain.explain("HTTPS://Example.COM:443/docs/index.html", root=feed_tree)
    assert answer.domain == "example.com"
    assert answer.hits


def test_normalise_strips_what_a_report_pastes():
    assert explain_domain.normalise_domain(" https://WWW.Example.com/path?q=1 ") == "www.example.com"
    assert explain_domain.normalise_domain("example.com.") == "example.com"
    assert explain_domain.normalise_domain("user@example.com") == "example.com"


def test_headers_and_rpz_zone_lines_are_not_entries():
    for line in ("# example.com", "; example.com CNAME .", "@ 300 IN NS localhost.", "", "   "):
        assert explain_domain.parse_entry(line) is None
    assert explain_domain.parse_entry("0.0.0.0 example.com").kind == "hosts"
    assert explain_domain.parse_entry("127.0.0.1 example.com").name == "example.com"
    assert explain_domain.parse_entry("example.com CNAME .").kind == "rpz"
    assert explain_domain.parse_entry("example.com 300 IN CNAME .").kind == "rpz"


def test_generator_authored_domains_are_routable_to_this_repository(feed_tree):
    answer = explain_domain.explain("example.com", root=feed_tree)
    assert answer.verdict == "generated-here"
    assert answer.generator_services == ["demo_service"]
    rendered = explain_domain.render(answer, None)
    assert "remove it there in a pull request" in rendered


def test_an_upstream_domain_is_not_routable_here(feed_tree):
    write(feed_tree, "services/custom_only.txt", "")
    answer = explain_domain.explain("alpha-example.net", root=feed_tree)
    assert answer.verdict == "upstream-feed"
    assert answer.generator_services == []
    assert "fix it at the source" in explain_domain.render(answer, None)


def test_a_domain_that_is_not_published_says_so_instead_of_failing(feed_tree):
    answer = explain_domain.explain("not-listed.test", root=feed_tree)
    assert answer.verdict == "not-published"
    rendered = explain_domain.render(answer, None)
    assert "not in any published feed" in rendered
    assert "wildcard" in rendered


def test_the_json_output_carries_the_same_facts(feed_tree):
    payload = json.loads(
        json.dumps([explain_domain.explain("example.com", root=feed_tree).as_dict()])
    )
    assert payload[0]["verdict"] == "generated-here"
    assert {hit["feed"] for hit in payload[0]["hits"]} == set(feeds(explain_domain.explain("example.com", root=feed_tree)))


def test_the_cli_exits_zero_for_a_domain_nobody_blocks(feed_tree, capsys):
    code = explain_domain.main(["not-listed.test", "--root", str(feed_tree)])
    assert code == 0, "an unpublished domain is an answer, not an error"
    assert "not in any published feed" in capsys.readouterr().out


def test_ref_mode_answers_for_the_committed_tree_not_the_working_copy(tmp_path, monkeypatch):
    """A report quotes a revision; the answer has to be the one that revision gives."""
    repo = tmp_path / "repo"
    repo.mkdir()
    write(repo, "services/lists/malware/urlhaus.txt", HOSTS_FEED)
    write(repo, "scripts/custom_domains.json", "{}")
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
    }
    for arguments in (
        ["init", "-q", "-b", "main"],
        ["add", "-A"],
        ["commit", "-q", "-m", "feeds"],
    ):
        subprocess.run(["git", *arguments], cwd=str(repo), check=True, capture_output=True, env={**os.environ, **env})

    # The working copy stops blocking the name; the committed tree still does.
    write(repo, "services/lists/malware/urlhaus.txt", "# nothing here\n")

    committed = explain_domain.explain("example.com", ref="HEAD", cwd=repo)
    working = explain_domain.explain("example.com", root=repo)
    assert feeds(committed) == ["services/lists/malware/urlhaus.txt"]
    assert working.verdict == "not-published"


def test_an_unknown_revision_is_reported_not_silently_answered(tmp_path):
    code = explain_domain.main(["example.com", "--root", str(tmp_path), "--ref", "origin/nope"])
    assert code == 2


def test_the_readme_and_the_issue_form_document_the_same_command():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    form = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feed_correction.yml").read_text(encoding="utf-8")
    assert "scripts/explain_domain.py" in readme
    assert "scripts/explain_domain.py" in form
    assert "feed_correction.yml" in readme
    # The report form must ask for the output, or it arrives unroutable.
    assert "explain_domain.py" in form and "origin:" in form
