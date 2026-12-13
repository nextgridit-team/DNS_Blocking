"""An excluded name must never reach a published file, from any feed, in any profile.

The 2026-12-08 daily publish failed closed on the real tree:

    [services] services/lists/tracking/blp_tracking.txt: excluded exact domain 'github.com' is still present
    [services] services/categories/tracking.txt: excluded exact domain 'github.com' is still present

`source_policies.json` excludes `github.com`, an upstream tracking feed listed one
of its subdomains, and the registrable-domain profile collapsed that subdomain
back into the apex. The gate was right to stop the run, but the same shape is
reachable from the category bundles and the recommended bundles as well, and
nothing in the suite drove the whole profile write path to prove otherwise.

These cases start from synthetic upstream bytes (a hosts-format export and a
plain list), parse them with the real extractors, and then assert over every file
the profile writes — so a new output path cannot quietly reintroduce the apex.
"""

import ast
import sys
from collections import defaultdict
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402
import validate_lists  # noqa: E402


HOSTS_EXPORT = """\
# synthetic hosts export - mirrors an upstream tracking feed
0.0.0.0 github.com
0.0.0.0 collector.github.com
0.0.0.0 tracker.example
0.0.0.0 cdn.tracker.example
"""

PLAIN_LIST = """\
# synthetic plain list
collector.github.com
ads.example
sub.ads.example
"""

TIMESTAMP = "2026-12-09 00:00:00 UTC"


def services_from_feeds(policies):
    """Build the service table the builder gets after fetching the two feeds."""
    services = defaultdict(generator.make_service_record)

    services["blp_tracking"] = {
        "group": "tracking",
        "name": "BPL Tracking",
        "domains": generator.extract_domains_from_hosts_file(HOSTS_EXPORT),
        "preserve_subdomains": False,
        "source_urls": {"https://feeds.example.invalid/tracking.txt"},
    }
    services["blp_ads"] = {
        "group": "tracking",
        "name": "BPL Ads",
        "domains": generator.extract_domains_from_plain_list(PLAIN_LIST),
        "preserve_subdomains": False,
        "source_urls": {"https://feeds.example.invalid/ads.txt"},
    }

    generator.apply_source_policies(services, policies)
    return services


def published_names(path: Path):
    """Return the names a file actually blocks."""
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith(("0.0.0.0 ", "127.0.0.1 ")):
            names.append(stripped.split()[1])
        elif stripped.endswith(" CNAME ."):
            names.append(stripped.split()[0])
        else:
            names.append(stripped)
    return names


def every_published_file(root: Path):
    return sorted(p for p in root.rglob("*") if p.is_file() and p.suffix in {".txt", ".rpz"})


@pytest.fixture
def built_services(tmp_path, monkeypatch):
    """Write the services profile from the synthetic feeds into a private tree."""
    monkeypatch.chdir(tmp_path)
    policies = generator.load_source_policies()
    services = services_from_feeds(policies)
    generator.generate_profile_outputs("services", services, TIMESTAMP, policies)
    return tmp_path, policies, services


def test_the_excluded_apex_never_reaches_any_published_file(built_services):
    root, _, _ = built_services

    files = every_published_file(root / "services")
    assert files, "the fixture must publish files, otherwise this proves nothing"

    offenders = {p.relative_to(root).as_posix(): [n for n in published_names(p) if n == "github.com"] for p in files}
    offenders = {path: names for path, names in offenders.items() if names}
    assert offenders == {}, f"excluded apex published by {offenders}"


def test_the_sibling_feed_still_publishes_its_own_names(built_services):
    """Exclusion must not empty the feed that happens to be listed next to it."""
    root, _, _ = built_services

    tracking = published_names(root / "services/lists/tracking/blp_tracking.txt")
    ads = published_names(root / "services/lists/tracking/blp_ads.txt")

    assert tracking == ["tracker.example"]
    assert ads == ["ads.example"]


def test_a_listed_subdomain_does_not_collapse_into_the_excluded_apex(built_services):
    """This is the exact shape that failed the run: collector.github.com → github.com."""
    root, _, services = built_services

    assert "collector.github.com" in services["blp_tracking"]["domains"], (
        "the raw feed name must survive policy application, so the collapse is what this pins"
    )
    assert "github.com" not in published_names(root / "services/lists/tracking/blp_tracking.txt")
    assert "github.com" not in published_names(root / "services/categories/tracking.txt")
    assert "github.com" not in published_names(root / "services/recommended/home_safe.txt")


def test_the_category_bundle_keeps_the_names_that_are_not_excluded(built_services):
    root, _, _ = built_services

    category = published_names(root / "services/categories/tracking.txt")
    assert category == ["ads.example", "tracker.example"]


def test_the_validator_accepts_the_tree_that_the_failing_run_rejected(built_services, monkeypatch):
    """Same check that failed the 2026-12-08 publish, run over the fixture tree."""
    root, policies, _ = built_services
    monkeypatch.setattr(validate_lists, "load_head_text", lambda path: None)

    profile = generator.get_output_profile("services")
    checked = []
    for relative in ("services/lists/tracking/blp_tracking.txt", "services/categories/tracking.txt"):
        summary, issues = validate_lists.validate_file(root / relative, "services", profile, policies)
        checked.append(relative)
        assert [issue["message"] for issue in issues] == [], f"{relative} reported {issues}"
        assert summary["domain_count"] > 0, summary

    assert len(checked) == 2


def test_an_exact_host_layer_drops_only_the_apex(tmp_path, monkeypatch):
    """The security/rpz layers preserve exact hosts, so only the apex is excluded."""
    monkeypatch.chdir(tmp_path)
    policies = generator.load_source_policies()

    services = defaultdict(generator.make_service_record)
    services["urlhaus"] = {
        "group": "malware",
        "name": "URLhaus",
        "domains": generator.extract_domains_from_hosts_file(HOSTS_EXPORT),
        "preserve_subdomains": False,
        "source_urls": {"https://feeds.example.invalid/urlhaus.txt"},
    }
    generator.apply_source_policies(services, policies)
    generator.generate_profile_outputs("rpz", services, TIMESTAMP, policies)

    files = every_published_file(tmp_path / "rpz")
    assert files
    for path in files:
        names = published_names(path)
        assert "github.com" not in names, f"{path} published the excluded apex"
        assert "collector.github.com" in names, f"{path} dropped an exact host it should keep"


def test_a_feed_that_is_only_the_excluded_apex_publishes_an_empty_file(tmp_path, monkeypatch):
    """Nothing to publish is not an error — but it must not publish the apex either."""
    monkeypatch.chdir(tmp_path)
    policies = generator.load_source_policies()

    services = defaultdict(generator.make_service_record)
    services["apex_only"] = {
        "group": "tracking",
        "name": "Apex Only",
        "domains": {"github.com"},
        "preserve_subdomains": False,
        "source_urls": {"https://feeds.example.invalid/apex.txt"},
    }
    generator.apply_source_policies(services, policies)
    generator.generate_profile_outputs("services", services, TIMESTAMP, policies)

    for path in every_published_file(tmp_path / "services"):
        assert published_names(path) == [], f"{path} published {published_names(path)}"


def test_a_synthetic_policy_exclusion_is_honoured_the_same_way(tmp_path, monkeypatch):
    """The behaviour is the policy mechanism, not a hard-coded github.com."""
    monkeypatch.chdir(tmp_path)
    policies = generator.load_source_policies()
    policies["defaults"]["exclude_exact"] = ["tracked.example"]
    policies["defaults"]["exclude_suffix"] = ["spy.example"]

    services = defaultdict(generator.make_service_record)
    services["synthetic"] = {
        "group": "tracking",
        "name": "Synthetic",
        "domains": {"tracked.example", "a.tracked.example", "beacon.spy.example", "keep.example"},
        "preserve_subdomains": False,
        "source_urls": {"https://feeds.example.invalid/synthetic.txt"},
    }
    generator.apply_source_policies(services, policies)
    generator.generate_profile_outputs("services", services, TIMESTAMP, policies)

    names = set()
    for path in every_published_file(tmp_path / "services"):
        names.update(published_names(path))

    assert names == {"keep.example"}, names


def test_omitting_the_policy_publishes_the_apex_which_is_why_main_passes_it(tmp_path, monkeypatch):
    """The failure mode the guard below exists for, reproduced on purpose.

    ``generate_profile_outputs`` defaults ``policies`` to None, and a None policy
    silently means "no exclusion". The 2026-12-08 run published the apex through
    exactly this shape, so the two calls are asserted side by side: the shape
    without policies leaks it, the shape main() uses does not.
    """
    (tmp_path / "without").mkdir()
    (tmp_path / "with").mkdir()
    monkeypatch.chdir(tmp_path / "without")
    policies = generator.load_source_policies()
    services = services_from_feeds(policies)

    generator.generate_profile_outputs("services", services, TIMESTAMP)
    leaked = published_names(tmp_path / "without" / "services/lists/tracking/blp_tracking.txt")
    assert "github.com" in leaked, (
        "if this stops leaking, generate_profile_outputs now loads a default policy "
        "on its own — update the docstring and this test"
    )

    monkeypatch.chdir(tmp_path / "with")
    generator.generate_profile_outputs("services", services, TIMESTAMP, policies=policies)
    filtered = published_names(tmp_path / "with" / "services/lists/tracking/blp_tracking.txt")
    assert "github.com" not in filtered


def test_every_call_site_passes_the_policy():
    """`policies=` is the difference between a filtered tree and a leaky one."""
    tree = ast.parse((REPO_ROOT / "scripts" / "generator.py").read_text(encoding="utf-8"))
    calls = []

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node):
            if isinstance(node.func, ast.Name) and node.func.id == "generate_profile_outputs":
                calls.append(node)
            self.generic_visit(node)

    Visitor().visit(tree)
    assert calls, "the builder must generate the profiles somewhere"

    missing = [
        node.lineno
        for node in calls
        if not any(keyword.arg == "policies" for keyword in node.keywords) and len(node.args) < 4
    ]
    assert missing == [], (
        f"scripts/generator.py:{missing} call generate_profile_outputs without policies; "
        "that publishes an unfiltered tree"
    )
