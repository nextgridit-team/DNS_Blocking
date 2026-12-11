"""An optional feed outage must leave last-known-good evidence, not a hole.

The P0 acceptance line in #64 is: "a failed optional provider keeps its last good
bytes and retrieval date, and the recovery is reported on the next successful
update". The tree has had the mechanism — keep-previous plus
``PRUNE_PROTECTED_SERVICES`` — but every existing test stubs that set by hand
(``monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", {"flaky_feed"})``),
so nothing covered the wiring that derives it from the sources that actually
failed. That wiring is the difference between a retained feed and a deleted one.

These cases drive the production path from synthetic state: a tree published by
an earlier run, a failure recorded for one optional source, the mitigation step
that ``main()`` runs, and the prune that follows. Every assertion is made against
bytes and stamps on disk, so "last good" means the same file a subscriber fetched.
"""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402


OLD_STAMP = "2026-12-01 00:00:00 UTC"
NEW_STAMP = "2026-12-09 00:00:00 UTC"


def make_policies(required: dict) -> dict:
    """Defaults are required; the named feeds are optional."""
    policies = {
        "defaults": {"required": True, "exclude_exact": [], "exclude_suffix": []},
        "categories": {},
        "services": {service: {"required": is_required} for service, is_required in required.items()},
    }
    return policies


def make_profile(root: Path) -> dict:
    return {
        "format": "hosts",
        "file_extension": ".txt",
        "lists_dir": root / "lists",
        "categories_dir": root / "categories",
        "recommended_dir": root / "recommended",
    }


def publish(profile: dict, path: Path, domains, stamp: str) -> None:
    """Write one feed the way a successful run does, stamp included."""
    header = f"# Generated: {stamp}\n# Entries: {len(domains)}"
    generator.write_output_file(profile, path, set(domains), header, preserve_subdomains=False)


def read_bytes(path: Path) -> bytes:
    return path.read_bytes()


@pytest.fixture(autouse=True)
def isolated_generator_state(monkeypatch):
    """Failures and protections are module-level; a leak between cases hides the defect."""
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", set())


@pytest.fixture
def published_tree(tmp_path, monkeypatch):
    """A tree as an earlier run left it: two feeds, both healthy, plus an orphan."""
    profile = make_profile(tmp_path)
    flaky = profile["lists_dir"] / "malware" / "flaky.txt"
    steady = profile["lists_dir"] / "malware" / "steady.txt"
    orphan = profile["lists_dir"] / "malware" / "retired.txt"

    publish(profile, flaky, {"old-flaky.example"}, OLD_STAMP)
    publish(profile, steady, {"old-steady.example"}, OLD_STAMP)
    publish(profile, orphan, {"retired.example"}, OLD_STAMP)

    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", set())
    return profile, flaky, steady, orphan


def test_an_optional_failure_protects_its_file_from_pruning(published_tree):
    profile, flaky, steady, orphan = published_tree
    before = read_bytes(flaky)

    generator.record_source_failure("https://flaky.example/feed.txt", "503 Service Unavailable", "flaky")
    optional = generator.assert_no_source_failures(policies=make_policies({"flaky": False}))
    protected = generator.protect_retained_outputs(optional)

    assert protected == {"flaky"}
    # The healthy feed is rewritten this run; the retired one is not, and is pruned.
    publish(profile, steady, {"new-steady.example"}, NEW_STAMP)
    removed = generator.prune_stale_outputs("services", {steady})

    assert [path.name for path in removed] == ["retired.txt"]
    assert orphan.exists() is False
    assert flaky.exists() is True
    assert read_bytes(flaky) == before, "the retained feed must be the same bytes a subscriber has"


def test_the_retained_stamp_does_not_advance_while_its_sibling_advances(published_tree):
    profile, flaky, steady, _ = published_tree
    generator.record_source_failure("https://flaky.example/feed.txt", "503 Service Unavailable", "flaky")
    generator.protect_retained_outputs(
        generator.assert_no_source_failures(policies=make_policies({"flaky": False}))
    )
    publish(profile, steady, {"new-steady.example"}, NEW_STAMP)
    generator.prune_stale_outputs("services", {steady})

    assert OLD_STAMP in flaky.read_text(encoding="utf-8"), "a retained feed keeps its own retrieval date"
    assert NEW_STAMP not in flaky.read_text(encoding="utf-8")
    assert NEW_STAMP in steady.read_text(encoding="utf-8"), "the sibling that succeeded must move forward"


def test_the_recovery_replaces_the_retained_bytes_on_the_next_run(published_tree):
    profile, flaky, steady, _ = published_tree
    generator.record_source_failure("https://flaky.example/feed.txt", "503 Service Unavailable", "flaky")
    generator.protect_retained_outputs(
        generator.assert_no_source_failures(policies=make_policies({"flaky": False}))
    )
    publish(profile, steady, {"new-steady.example"}, NEW_STAMP)
    generator.prune_stale_outputs("services", {steady})
    retained = read_bytes(flaky)

    # Next run: the source answers again, nothing is protected, nothing is pruned.
    generator.SOURCE_FAILURES.clear()
    generator.PRUNE_PROTECTED_SERVICES.clear()
    generator.protect_retained_outputs(
        generator.assert_no_source_failures(policies=make_policies({"flaky": False}))
    )
    publish(profile, flaky, {"fresh-flaky.example"}, NEW_STAMP)
    removed = generator.prune_stale_outputs("services", {flaky, steady})

    assert removed == []
    assert read_bytes(flaky) != retained, "recovery must replace the last good bytes"
    assert "fresh-flaky.example" in flaky.read_text(encoding="utf-8")
    assert NEW_STAMP in flaky.read_text(encoding="utf-8")


def test_the_operator_report_names_the_service_url_and_reason(published_tree, tmp_path, monkeypatch):
    _, _, _, _ = published_tree
    report_path = tmp_path / "unavailable_sources.json"
    monkeypatch.setenv("DNSB_UNAVAILABLE_SOURCES", str(report_path))

    generator.record_source_failure("https://flaky.example/feed.txt", "503 Service Unavailable", "flaky")
    generator.protect_retained_outputs(
        generator.assert_no_source_failures(policies=make_policies({"flaky": False}))
    )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert [(row["service"], row["reason"]) for row in report] == [
        ("flaky", "503 Service Unavailable")
    ]
    assert report[0]["url"] == "https://flaky.example/feed.txt"


def test_no_report_is_written_when_every_source_answered(tmp_path, monkeypatch):
    report_path = tmp_path / "unavailable_sources.json"
    monkeypatch.setenv("DNSB_UNAVAILABLE_SOURCES", str(report_path))
    generator.PRUNE_PROTECTED_SERVICES.clear()

    assert generator.protect_retained_outputs([]) == set()
    assert not report_path.exists()


def test_a_required_failure_aborts_before_anything_is_touched(published_tree):
    _, flaky, steady, orphan = published_tree
    snapshot = {path: read_bytes(path) for path in (flaky, steady, orphan)}

    generator.record_source_failure("https://required.example/feed.txt", "404 Not Found", "required_feed")

    with pytest.raises(generator.SourceUnavailableError) as excinfo:
        generator.assert_no_source_failures(policies=make_policies({"required_feed": True}))

    assert "required source(s) could not be read" in str(excinfo.value)
    assert generator.PRUNE_PROTECTED_SERVICES == set()
    for path, content in snapshot.items():
        assert read_bytes(path) == content


def test_an_untagged_failure_cannot_be_proven_survivable(published_tree):
    """Without a service id the run cannot know what to retain, so it refuses."""
    generator.record_source_failure("https://unknown.example/feed.txt", "503 Service Unavailable")

    with pytest.raises(generator.SourceUnavailableError):
        generator.assert_no_source_failures(policies=make_policies({}))


def test_too_many_optional_failures_is_systemic(published_tree):
    for index in range(generator.MAX_OPTIONAL_SOURCE_FAILURES + 1):
        generator.record_source_failure(
            f"https://flaky{index}.example/feed.txt", "503 Service Unavailable", f"flaky{index}"
        )
    policies = make_policies({f"flaky{index}": False for index in range(generator.MAX_OPTIONAL_SOURCE_FAILURES + 1)})

    with pytest.raises(generator.SourceUnavailableError) as excinfo:
        generator.assert_no_source_failures(policies=policies)

    assert "optional source(s) could not be read" in str(excinfo.value)


def test_main_wires_the_protection_to_the_run_that_actually_failed():
    """The call site is the part that cannot be exercised without running main().

    Independent review of the first version found that deleting the
    ``protect_retained_outputs(...)`` call inside ``main()`` — or passing ``[]`` —
    left the whole suite green, so "proven end to end" only held from
    ``protect_retained_outputs`` onward. main() writes to the repository and
    reads the network, so the wiring is pinned structurally instead: an AST walk
    over the module source asserts the call exists inside ``main``, after the
    refusal check, and receives that check's return value. This fails if the hop
    is deleted, moved before the check, or handed a hard-coded empty list.
    """
    import ast
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "scripts" / "generator.py").read_text()
    tree = ast.parse(source)

    main_fn = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"
    )
    assert_calls, protect_calls = [], []
    for node in ast.walk(main_fn):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name == "assert_no_source_failures":
            assert_calls.append(node)
        if name == "protect_retained_outputs":
            protect_calls.append(node)

    assert len(assert_calls) == 1, "main() must refuse exactly once, at one place"
    assert len(protect_calls) == 1, "main() must protect the retained outputs exactly once"
    check, protect = assert_calls[0], protect_calls[0]
    assert check.lineno < protect.lineno, "protection must run after the refusal check"

    assert len(protect.args) == 1, "protection takes exactly the failed sources"
    passed = protect.args[0]
    assert isinstance(passed, ast.Name) and passed.id == "optional_failures", (
        "the protection must receive the value returned by the refusal check, "
        f"not {type(passed).__name__}"
    )
    assigned_from_check = any(
        isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == passed.id for t in node.targets)
        and isinstance(node.value, ast.Call)
        and (getattr(node.value.func, "id", None) == "assert_no_source_failures")
        for node in ast.walk(main_fn)
    )
    assert assigned_from_check, (
        "optional_failures must come from assert_no_source_failures(), not be built by hand"
    )
