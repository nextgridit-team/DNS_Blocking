"""The subscriber update/rollback drill is recorded, and the record is checked.

The drill itself (`scripts/rollback_drill.sh`) runs two disposable resolvers —
dnsmasq for a hosts-format feed and Unbound with respip for an RPZ feed — and
installs generation 1, updates to generation 2, then reverts to generation 1,
querying after every step. Its results are recorded in `docs/rollback-drill.json`.

These tests keep that record honest without needing a resolver: they re-derive
what every query *should* answer from the fixture bytes, compare that with what
the drill observed, and confirm the fixtures are the ones the record names. A
record that drifts from the fixtures, or a fixture edited without re-running the
drill, fails here.
"""

from pathlib import Path
import hashlib
import json
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

RECORD = json.loads((REPO_ROOT / "docs" / "rollback-drill.json").read_text(encoding="utf-8"))

SUFFIX = ".rollback.example.com"
EXCEPTED = "excepted" + SUFFIX
#: The stub upstream answers every name it is asked with this address.
STUB_IP = "93.184.216.34"
#: The operator exception the subscriber configures locally.
EXCEPTION_IP = "198.51.100.7"


def fixture_bytes(relative: str) -> bytes:
    return (REPO_ROOT / relative).read_bytes()


def fixture_domains(backend: str, generation: str) -> set:
    """Return the names a generation of a feed blocks, read from the fixture."""
    relative = RECORD["feeds"][backend]["generations"][generation]["fixture"]
    text = fixture_bytes(relative).decode("utf-8")
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "$", "@")) or line.upper().startswith("IN "):
            continue
        if line.startswith("0.0.0.0 "):
            names.add(line.split()[1])
        elif line.endswith(" CNAME ."):
            names.add(line.split()[0])
    return names


def observed(backend: str, generation: str, probe: str) -> str:
    for row in RECORD["queries"]:
        if (
            row["backend"] == backend
            and row["generation"] == generation
            and row["probe"] == probe
        ):
            return row["observed"]
    raise AssertionError(f"no recorded observation for {backend}/{generation}/{probe}")


def probe_name(probe: str) -> str:
    return probe + SUFFIX


def is_denied(backend: str, value: str) -> bool:
    if backend == "hosts":
        return value == "0.0.0.0"
    return value.split("/")[0] == "NXDOMAIN"


def test_recorded_fixtures_are_the_ones_on_disk():
    for backend, spec in RECORD["feeds"].items():
        for generation, entry in spec["generations"].items():
            digest = hashlib.sha256(fixture_bytes(entry["fixture"])).hexdigest()
            assert digest == entry["fixture_sha256"], (
                f"{entry['fixture']} changed since the drill ran; re-run "
                f"scripts/rollback_drill.sh and update docs/rollback-drill.json"
            )
            assert digest == entry["sha256"], "served bytes must be the fixture bytes"


def test_generations_differ_and_the_revert_restores_the_first():
    for backend, spec in RECORD["feeds"].items():
        v1, v2, revert = (
            spec["generations"]["v1"]["sha256"],
            spec["generations"]["v2"]["sha256"],
            spec["generations"]["revert"]["sha256"],
        )
        assert v1 != v2, f"{backend}: update did not change the published bytes"
        assert revert == v1, f"{backend}: revert did not restore the generation-1 bytes"


def test_feeds_are_published_under_the_stable_paths():
    assert RECORD["feeds"]["hosts"]["path"] == "services/recommended/home_safe.txt"
    assert RECORD["feeds"]["rpz"]["path"] == "rpz/recommended/security.rpz"
    for backend, spec in RECORD["feeds"].items():
        assert (REPO_ROOT / spec["path"]).is_file(), f"{backend} path is not tracked"


@pytest.mark.parametrize("backend", ["hosts", "rpz"])
def test_every_recorded_answer_matches_the_feed_it_served(backend):
    """Deny/allow/exception follow from the fixture bytes, not from the drill."""
    for generation in ("v1", "v2", "revert"):
        blocked = fixture_domains(backend, generation)
        for row in RECORD["queries"]:
            if row["backend"] != backend or row["generation"] != generation:
                continue
            name = probe_name(row["probe"])
            value = row["observed"]
            if name == EXCEPTED:
                # The operator exception lives in the resolver config, so the
                # name is allowed even though both generations block it.
                assert name in blocked, "the fixture must block the excepted name"
                if backend == "hosts":
                    assert value == STUB_IP, f"{name} was not excepted: {value}"
                else:
                    assert value == f"NOERROR/{EXCEPTION_IP}", (
                        f"{name} was not excepted: {value}"
                    )
                continue
            if name in blocked:
                assert is_denied(backend, value), f"{generation}: {name} should be denied, got {value}"
            else:
                assert not is_denied(backend, value), f"{generation}: {name} should pass, got {value}"
                assert STUB_IP in value, f"{generation}: {name} did not reach the upstream: {value}"


def test_update_and_revert_flip_the_expected_names():
    for backend in ("hosts", "rpz"):
        v1 = fixture_domains(backend, "v1")
        v2 = fixture_domains(backend, "v2")
        # The fixture pair is only meaningful if the update both adds and drops.
        assert v2 - v1, f"{backend}: generation 2 adds nothing"
        assert v1 - v2, f"{backend}: generation 2 drops nothing"
        added = next(iter(v2 - v1))
        assert is_denied(backend, observed(backend, "v2", added.rsplit(SUFFIX)[0]))
        assert not is_denied(backend, observed(backend, "v1", added.rsplit(SUFFIX)[0]))


def test_fixtures_are_synthetic_and_labelled():
    for backend, spec in RECORD["feeds"].items():
        for entry in spec["generations"].values():
            text = fixture_bytes(entry["fixture"]).decode("utf-8")
            assert "Synthetic rollback drill feed" in text
            assert "Generated:" in text
            for line in text.splitlines():
                if SUFFIX in line:
                    assert SUFFIX in line
                    assert ".invalid" not in line, "resolvers special-case .invalid"
    assert RECORD["exception_address"] == EXCEPTION_IP


def test_local_exception_copy_never_equals_the_published_feed():
    """The Pi-hole-style whitelist edits the resolver's copy, not the feed.

    Equal hashes would mean the excepted name was never removed, which is the
    bug this assertion caught in the first drill run.
    """
    copies = RECORD["local_exception_copy_sha256"]["hosts"]
    for generation in ("v1", "v2"):
        assert copies[generation]["sha256"] != RECORD["feeds"]["hosts"]["generations"][generation]["sha256"]


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_the_drill_refuses_answers_it_did_not_produce(tmp_path):
    """A foreign listener on a drill port must abort the run, not be recorded.

    The drill's value is that each recorded answer came from the resolver it
    started. Before this guard, a leftover process holding the RPZ port answered
    in the drill's place: three steps were recorded as that process's answers and
    the script exited 0. Now it refuses before starting anything.
    """
    import shutil
    import subprocess

    dnsmasq = shutil.which("dnsmasq")
    dig = shutil.which("dig")
    if dnsmasq is None or dig is None:
        pytest.skip("dnsmasq/dig not installed")

    hosts_port, rpz_port, stub_port = _free_port(), _free_port(), _free_port()
    foreign = subprocess.Popen(
        [dnsmasq, "--no-daemon", f"--port={rpz_port}", "--listen-address=127.0.0.1",
         "--bind-interfaces", "--no-resolv", "--address=/#/198.51.100.9"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(30):
            probe = subprocess.run(
                [dig, "+short", "+time=1", "+tries=1", "@127.0.0.1", "-p", str(rpz_port),
                 "blocked-one" + SUFFIX],
                capture_output=True, text=True, timeout=10,
            )
            if "198.51.100.9" in probe.stdout:
                break
            import time as _time
            _time.sleep(0.2)
        else:
            pytest.skip("could not start a foreign listener for the port guard")

        scratch = tmp_path / "drill"
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOSTS_PORT": str(hosts_port),
            "RPZ_PORT": str(rpz_port),
            "STUB_PORT": str(stub_port),
        }
        run = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "rollback_drill.sh"), str(scratch)],
            capture_output=True, text=True, timeout=180, env=env,
        )
        report = (scratch / "results.txt").read_text(encoding="utf-8")
        assert run.returncode == 2, (
            f"expected the drill to refuse (exit 2), got {run.returncode}:\n{report}"
        )
        assert "already has a listener" in report, report
        assert "blocked-one=" not in report, (
            "the drill recorded query rows although the port was not its own:\n" + report
        )
    finally:
        foreign.terminate()
        try:
            foreign.wait(timeout=10)
        except subprocess.TimeoutExpired:
            foreign.kill()
