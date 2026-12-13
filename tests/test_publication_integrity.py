"""Release-level publication integrity: two generations, and no junk publishes.

P1 of the release tracker (#64) asks for three things at the *publish* boundary,
rather than inside one helper:

* every downstream path a subscriber may have pinned is still there, with the
  same content, after the next generation is written;
* a malformed or unexpectedly empty upstream cannot replace the last usable
  feed;
* the atomic write, the retry budget and the recovery path behave when they are
  exercised.

The individual gates are unit-tested elsewhere. What was missing is the chain:
``enforce_min_entries`` -> ``assert_no_source_failures`` ->
``generate_profile_outputs`` -> ``prune_stale_outputs``, which is the order the
pipeline actually runs them in, and a drift check against a *real* ``git show
HEAD:`` baseline (every existing drift test stubs ``load_head_text``).
"""

from collections import defaultdict
from pathlib import Path
import hashlib
import os
import subprocess
import sys

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402
import validate_lists  # noqa: E402

GEN_ONE = "2026-12-08 18:03:18 UTC"
GEN_TWO = "2026-12-09 01:50:23 UTC"


def make_profile(root: Path) -> dict:
    return {
        "lists_dir": root / "lists",
        "categories_dir": root / "categories",
        "recommended_dir": root / "recommended",
        "file_extension": ".txt",
        "format": "hosts",
        "include_groups": None,
        "force_exact_groups": set(),
        "force_exact_services": set(),
        "recommended_bundles": [],
        "quality_report_path": root / "quality_report.json",
    }


def services_with(**specs):
    services = defaultdict(generator.make_service_record)
    for service_id, domains in specs.items():
        services[service_id] = {
            "group": "malware",
            "name": service_id.replace("_", " ").title(),
            "domains": set(domains),
            # Every fetched service names its upstream; a fixture that omits it
            # would be refused by the provenance gate instead of publishing.
            "source_urls": {f"https://feeds.example.invalid/{service_id}.txt"},
        }
    return services


def publish(services, timestamp: str) -> dict:
    generator.generate_profile_outputs("services", services, timestamp)
    return snapshot(REPO_UNDER_TEST)


def snapshot(root: Path) -> dict:
    """Map every published file to its bytes hash, ignoring temp files."""
    files = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def entries(path: Path) -> list:
    """The domain lines of a published file, with the generated header removed."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]


@pytest.fixture
def published(tmp_path, monkeypatch):
    """A staged tree that the real profile writer publishes into."""
    global REPO_UNDER_TEST
    REPO_UNDER_TEST = tmp_path
    profile = make_profile(tmp_path)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    monkeypatch.setattr(generator, "build_profile_readme", lambda *a, **k: None)
    monkeypatch.setattr(generator, "SOURCE_FAILURES", [])
    monkeypatch.setattr(generator, "PRUNE_PROTECTED_SERVICES", set())
    return profile


def test_the_next_generation_keeps_every_published_path(published):
    """A generation that changes one source must not move or drop another's URL."""
    first = publish(
        services_with(
            feed_alpha=["alpha-one.example", "alpha-two.example"],
            feed_beta=["beta-one.example", "beta-two.example"],
        ),
        GEN_ONE,
    )
    assert first, "the first generation published nothing"

    second = publish(
        services_with(
            feed_alpha=["alpha-one.example", "alpha-two.example", "alpha-three.example"],
            feed_beta=["beta-one.example", "beta-two.example"],
        ),
        GEN_TWO,
    )

    assert set(second) == set(first), "the second generation changed the published path set"
    for relative, digest in second.items():
        assert digest == hashlib.sha256((REPO_UNDER_TEST / relative).read_bytes()).hexdigest()

    # The unchanged feed still carries the same entries; only its stamp moved.
    beta = REPO_UNDER_TEST / next(p for p in first if p.endswith("feed_beta.txt"))
    assert entries(beta) == ["0.0.0.0 beta-one.example", "0.0.0.0 beta-two.example"]
    assert GEN_TWO in beta.read_text(encoding="utf-8")

    alpha = REPO_UNDER_TEST / next(p for p in first if p.endswith("feed_alpha.txt"))
    assert "0.0.0.0 alpha-three.example" in entries(alpha)

    # Every published file is complete and no half-written temp survived.
    for relative in second:
        path = REPO_UNDER_TEST / relative
        assert path.read_text(encoding="utf-8").endswith("\n"), f"{relative} is truncated"
    assert not list(REPO_UNDER_TEST.rglob(".*.tmp"))


@pytest.mark.parametrize(
    "bad_payload",
    [set(), {"login.portal.example", "captive.example", "wifi.example"}],
    ids=["empty", "gate-page"],
)
def test_a_bad_payload_cannot_replace_the_published_list(published, bad_payload):
    """A 200 response carrying nothing usable must leave the previous feed alone.

    This is the exact chain the pipeline runs: the source's parse falls under its
    ``min_entries`` floor, it is dropped, the failure is recorded as optional, and
    the profile is republished without it. The published file must survive
    untouched, and the gate page's handful of strings must not appear anywhere.
    """
    publish(services_with(gate_feed=[f"real-{i}.example" for i in range(100)]), GEN_ONE)
    before = (REPO_UNDER_TEST / "lists" / "malware" / "gate_feed.txt").read_bytes()

    # Next run: the upstream answered 200 with an empty body or a gate page.
    services = services_with(gate_feed=bad_payload)
    policies = {
        "defaults": {},
        "categories": {},
        "services": {"gate_feed": {"group": "malware", "min_entries": 50, "required": False}},
    }

    dropped = generator.enforce_min_entries(services, policies)
    assert dropped == ["gate_feed"]
    optional = generator.assert_no_source_failures(policies=policies)
    assert [item.get("service") for item in optional] == ["gate_feed"]
    for failure in optional:
        generator.PRUNE_PROTECTED_SERVICES.add(failure["service"])

    summary = generator.generate_profile_outputs("services", services, GEN_TWO)
    written = {item["path"] for item in summary["service_stats"]}
    generator.prune_stale_outputs("services", written)

    after = REPO_UNDER_TEST / "lists" / "malware" / "gate_feed.txt"
    assert after.read_bytes() == before, "the gate page replaced a good feed"
    published_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in REPO_UNDER_TEST.rglob("*")
        if path.is_file() and path.suffix == ".txt"
    )
    for name in bad_payload:
        assert name not in published_text, "the bad payload leaked into the published tree"


def test_a_dead_required_source_writes_nothing(published):
    """A required failure aborts before any generation is written."""
    publish(services_with(required_feed=["keep.example"]), GEN_ONE)
    before = snapshot(REPO_UNDER_TEST)

    policies = {
        "defaults": {"required": True},
        "categories": {},
        "services": {"required_feed": {"group": "malware"}},
    }
    generator.record_source_failure("https://upstream.invalid/list", "connection reset", "required_feed")

    with pytest.raises(generator.SourceUnavailableError):
        generator.assert_no_source_failures(policies=policies)

    assert snapshot(REPO_UNDER_TEST) == before, "a failed run modified the published tree"


def test_too_many_optional_failures_abort_the_run(published):
    """Tolerating optional gaps has a ceiling; past it the run must stop."""
    services = {
        f"optional_{index}": {"group": "malware", "required": False}
        for index in range(generator.MAX_OPTIONAL_SOURCE_FAILURES + 1)
    }
    policies = {"defaults": {}, "categories": {}, "services": services}
    for service_id in services:
        generator.record_source_failure(
            f"https://upstream.invalid/{service_id}", "timeout", service_id
        )

    with pytest.raises(generator.SourceUnavailableError) as excinfo:
        generator.assert_no_source_failures(policies=policies)
    assert "more than the" in str(excinfo.value)


def test_drift_gate_reads_the_real_git_baseline(published, tmp_path, monkeypatch):
    """The drift limit is measured against the committed generation, not a stub.

    ``load_head_text`` shells out to ``git show HEAD:<path>``; every existing
    drift test replaces it, so a broken invocation would publish shrinking lists
    at full speed. Here the baseline comes from a real commit.
    """
    repo = tmp_path / "repo"
    list_path = repo / "lists" / "malware" / "core_list.txt"
    list_path.parent.mkdir(parents=True)
    list_path.write_text(
        "".join(f"0.0.0.0 baseline-{i}.example\n" for i in range(100)), encoding="utf-8"
    )
    git = ["git", "-c", "user.email=t@example.com", "-c", "user.name=test"]
    subprocess.run([*git, "init", "-q"], cwd=repo, check=True)
    subprocess.run([*git, "add", "-A"], cwd=repo, check=True)
    subprocess.run([*git, "commit", "-qm", "generation one"], cwd=repo, check=True)

    # The next generation is a gate page: three entries against a 100-entry baseline.
    list_path.write_text(
        "".join(f"0.0.0.0 short-{i}.example\n" for i in range(3)), encoding="utf-8"
    )

    profile = make_profile(repo)
    monkeypatch.setattr(generator, "REPO_ROOT", repo)
    monkeypatch.setattr(generator, "get_output_profile", lambda name: profile)
    policies = {
        "defaults": {"max_delta_pct": 50, "min_baseline_count_for_delta": 5},
        "categories": {},
        "services": {"core_list": {"group": "malware"}},
    }

    report, issues = validate_lists.validate_profile("services", policies)

    messages = [issue["message"] for issue in issues]
    assert any("drift" in message and "exceeds limit 50%" in message for message in messages), messages
    assert report["status"] == "failed"


def test_transient_failure_is_retried_and_permanent_failure_is_not(published, monkeypatch):
    """One 500 costs a retry; a 403 costs nothing because it cannot change."""
    calls = {"n": 0}

    class Response:
        def __init__(self, text="", status=200):
            self.text = text
            self.status_code = status
            self.content = text.encode()
            self.encoding = "utf-8"

        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.exceptions.HTTPError(f"{self.status_code}", response=self)

        def json(self):
            return {}

    def transient(url, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise requests.exceptions.ConnectionError("reset by peer")
        return Response("0.0.0.0 recovered.example\n")

    monkeypatch.setattr(generator.requests, "get", transient)
    monkeypatch.setattr(generator, "RETRY_DELAY", 0)
    assert generator.fetch_with_retry("https://upstream.invalid/list") == "0.0.0.0 recovered.example\n"
    assert calls["n"] == 2

    calls["n"] = 0

    def forbidden(url, *args, **kwargs):
        calls["n"] += 1
        return Response(status=403)

    monkeypatch.setattr(generator.requests, "get", forbidden)
    assert generator.fetch_with_retry("https://upstream.invalid/gone") is None
    assert calls["n"] == 1, "a permanent 4xx burnt the retry budget"


def test_atomic_write_leaves_the_previous_file_when_the_swap_fails(published, monkeypatch):
    """A failure at the last step must not destroy the served generation."""
    target = REPO_UNDER_TEST / "lists" / "malware" / "atomic.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("0.0.0.0 previous.example\n", encoding="utf-8")

    def broken_replace(src, dst):
        raise OSError("short write")

    monkeypatch.setattr(generator.os, "replace", broken_replace)
    with pytest.raises(OSError):
        generator.atomic_write_text(target, "0.0.0.0 next.example\n")

    assert target.read_text(encoding="utf-8") == "0.0.0.0 previous.example\n"
    assert not list(REPO_UNDER_TEST.rglob(".*.tmp")), "a temp file was left behind"
