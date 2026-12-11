"""The real-load check has to load the files subscribers actually subscribe to.

`verify_published_load.py` is the only check that hands published bytes to a
resolver, so which files it loads is the claim it makes. `--hosts-per-dir N` is
a smoke sample; `--all-aggregate` is the complete subscribed surface. If the
selection drifts -- if it starts picking per-source inputs under `*/lists/`, or
stops at the first profile tree -- the check reports "all feeds answered" for
files no subscriber downloads, or for a subset of the ones they do.

That second drift already happened: the selector named `services/recommended` and
`services/categories` by hand, so three advertised subscriptions --
`security/recommended/security.txt`, `hardening/categories/brand_impersonation.txt`
and `hardening/active_impersonation/categories/active_impersonation.txt` -- were
never loaded while every reported count stayed green. The selection is now derived
from the published trees themselves, and these tests hold it to that.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _verifier():
    spec = importlib.util.spec_from_file_location(
        "verify_published_load", REPO_ROOT / "scripts" / "verify_published_load.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _expected_surface():
    """Re-derive the published hosts surface by pattern, not via the selector."""
    return sorted(
        (
            path
            for path in REPO_ROOT.rglob("*.txt")
            if path.parent.name in {"recommended", "categories"}
            and ".git" not in path.parts
        ),
        key=str,
    )


def _readme_subscriptions():
    """Every published hosts file the README offers as a subscription."""
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    advertised = set()
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if not target.endswith(".txt") or target.startswith(("http://", "https://")):
            continue
        path = REPO_ROOT / target
        if path.is_file() and path.parent.name in {"recommended", "categories"}:
            advertised.add(path)
    return advertised


def test_the_aggregate_selection_is_every_publishing_tree():
    module = _verifier()
    picked = module._aggregate_hosts()

    trees = sorted(_rel(tree) for tree in module._profile_trees())
    assert trees == [
        "hardening",
        "hardening/active_impersonation",
        "rpz",
        "security",
        "services",
    ], "profile trees are discovered by walking the output directories, not named"
    assert sorted(picked, key=str) == _expected_surface()
    assert picked, "no aggregate feeds found; the check would load nothing"
    assert not [p for p in picked if "lists" in p.parts], (
        "per-source lists are inputs to the aggregates, not subscription files"
    )


def test_the_previously_skipped_subscriptions_are_loaded():
    """The files this change exists for: advertised, hosts-format, never loaded."""
    module = _verifier()
    picked = {_rel(p) for p in module._aggregate_hosts()}

    assert "security/recommended/security.txt" in picked
    assert "hardening/categories/brand_impersonation.txt" in picked
    assert "hardening/active_impersonation/categories/active_impersonation.txt" in picked
    assert "services/recommended/home_safe.txt" in picked


def test_every_advertised_hosts_subscription_is_loaded():
    """A README row is a promise; the load proof must cover the promise."""
    module = _verifier()
    picked = {p.resolve() for p in module._aggregate_hosts()}
    advertised = _readme_subscriptions()

    assert advertised, "README advertises no hosts-format subscriptions"
    missing = sorted(_rel(p) for p in advertised - picked)
    assert missing == [], f"advertised but never load-tested: {missing}"


def test_the_sample_mode_still_touches_every_directory():
    module = _verifier()
    picked = module._sampled_hosts(1)

    directories = {p.parent.name for p in picked}
    assert {"recommended", "categories"} <= directories
    assert len(picked) >= 2
    assert all(p.suffix == ".txt" for p in picked)
