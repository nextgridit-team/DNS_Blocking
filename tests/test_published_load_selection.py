"""The real-load check has to load the files subscribers actually subscribe to.

`verify_published_load.py` is the only check that hands published bytes to a
resolver, so which files it loads is the claim it makes. `--hosts-per-dir N` is
a smoke sample; `--all-aggregate` is the complete subscribed surface. If the
selection drifts -- for instance if it starts picking per-source lists under
`services/*/lists/` -- the check would report "all feeds answered" for files no
subscriber downloads, which is worse than no check at all.
"""

from __future__ import annotations

import importlib.util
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


def test_the_aggregate_selection_is_the_published_subscription_surface():
    module = _verifier()
    picked = module._aggregate_hosts()

    expected = sorted(
        (p for d in ("recommended", "categories")
         for p in (REPO_ROOT / "services" / d).glob("*.txt")),
        key=str,
    )
    assert sorted(picked, key=str) == expected, "aggregate selection is not the published surface"
    assert picked, "no aggregate feeds found; the check would load nothing"
    assert all(p.parent.parent.name == "services" for p in picked)
    assert not [p for p in picked if "lists" in p.parts], (
        "per-source lists are inputs to the aggregates, not subscription files"
    )


def test_the_sample_mode_still_touches_every_directory():
    module = _verifier()
    picked = module._sampled_hosts(1)

    directories = {p.parent.name for p in picked}
    assert {"recommended", "categories"} <= directories
    assert len(picked) >= 2
    assert all(p.suffix == ".txt" for p in picked)
