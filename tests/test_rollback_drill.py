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


DRILL_PAGE = REPO_ROOT / "docs" / "ROLLBACK_DRILL.md"

#: How the page prints a recorded answer, per backend. The record keeps the raw
#: observation (`0.0.0.0`, `NXDOMAIN/none`, `NOERROR/198.51.100.7`); the table
#: prints what a subscriber reads off their own resolver.
ANSWER_PRINTING = {
    "hosts": lambda observed: "denied" if observed == "0.0.0.0" else "allowed",
    "rpz": lambda observed: "NOERROR " + observed.split("/", 1)[1]
    if observed.startswith("NOERROR/") and observed.split("/", 1)[1] != STUB_IP
    else observed.split("/", 1)[0],
}


def page_tables() -> dict:
    """`{backend: [(step label, [sha, *answers])]}` parsed from the page's tables.

    Rows are keyed by the label the page prints ("install v1"), not by the
    generation, because `install v1` and `revert v1` serve the same generation
    and a generation-keyed dict silently drops one of them.
    """
    text = DRILL_PAGE.read_text(encoding="utf-8")
    out = {}
    for backend, marker in (("hosts", "### Hosts feed"), ("rpz", "### RPZ feed")):
        section = text.split(marker, 1)[1].split("### ", 1)[0]
        rows = []
        for line in section.splitlines():
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) < 7 or "…" not in cells[1]:
                continue
            rows.append((cells[0], cells))
        out[backend] = rows
    return out


#: Which recorded generation a printed step serves.
STEP_GENERATION = {"install v1": "v1", "update v2": "v2", "revert v1": "v1"}


def test_the_page_prints_the_checksum_the_record_recorded():
    """A `served sha256` the record does not contain cannot be reproduced by anyone.

    The hosts rows kept the pre-`04aa6a1299` fixture hashes after the fixtures
    were rewritten and the record regenerated in that same commit, so the page
    and the machine-readable record beside it disagreed. The RPZ rows were
    correct, which made the hosts rows look verified at a glance.
    """
    tables = page_tables()
    for backend, rows in tables.items():
        assert [label for label, _ in rows] == list(STEP_GENERATION), (
            f"ROLLBACK_DRILL.md's {backend} table no longer prints the three "
            f"drill steps: {[label for label, _ in rows]}"
        )
        for label, cells in rows:
            printed = cells[1].strip("`").rstrip("…")
            recorded = RECORD["feeds"][backend]["generations"][STEP_GENERATION[label]]["sha256"]
            assert printed == recorded[: len(printed)], (
                f"ROLLBACK_DRILL.md's {backend} {label} row prints served sha256 "
                f"{printed!r}, but docs/rollback-drill.json records {recorded[:12]!r} "
                f"for that generation - regenerate the table with the record"
            )


def test_the_page_prints_only_answers_the_record_supports():
    """Every cell in the two tables is a query the drill actually made."""
    tables = page_tables()
    probes = ["blocked-one", "blocked-two", "blocked-three", "unrelated", "excepted"]
    recorded = {
        (row["backend"], row["generation"], row["probe"]): row["observed"] for row in RECORD["queries"]
    }

    for backend, rows in tables.items():
        for label, cells in rows:
            generation = STEP_GENERATION[label]
            for probe, cell in zip(probes, cells[2:]):
                observed = recorded.get((backend, generation, probe))
                assert observed is not None, (
                    f"ROLLBACK_DRILL.md's {backend} {label} row prints {probe}={cell.strip('`')}, "
                    f"but the record has no such query"
                )
                expected = ANSWER_PRINTING[backend](observed)
                assert cell.strip("`") == expected, (
                    f"ROLLBACK_DRILL.md's {backend} {label} {probe} reads {cell.strip('`')!r}; "
                    f"the record observed {observed!r} (printed as {expected!r})"
                )


DRILL_LOG = REPO_ROOT / "docs" / "rollback-drill-results.txt"

#: The log prints each step as a phrase; the record keys the same step by
#: generation. `revert` is spelled out because it serves v1 again.
LOG_STEPS = {"generation 1 install": "v1", "generation 2 update": "v2", "revert to generation 1": "revert"}


def drill_log() -> dict:
    """`{backend: {generation: {"feed": sha, "local": sha|None, "answers": {probe: raw}}}}`.

    Parsed from `scripts/rollback_drill.sh`'s own output format, so a change to
    the script's `say` calls breaks this test rather than silently emptying it.
    """
    backend = None
    step = None
    out = {}
    for line in DRILL_LOG.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("== hosts backend"):
            backend, out[backend] = "hosts", {}
        elif stripped.startswith("== RPZ backend"):
            backend, out[backend] = "rpz", {}
        elif stripped in LOG_STEPS:
            step = LOG_STEPS[stripped]
            out[backend][step] = {"feed": None, "local": None, "answers": {}}
        elif stripped.startswith("feed sha256"):
            out[backend][step]["feed"] = stripped.split()[-1]
        elif stripped.startswith("local copy sha256"):
            out[backend][step]["local"] = stripped.split()[-1]
        elif "=" in stripped and stripped.split("=", 1)[0] in {
            "blocked-one",
            "blocked-two",
            "blocked-three",
            "unrelated",
            "excepted",
        }:
            for pair in stripped.split():
                name, _, value = pair.partition("=")
                out[backend][step]["answers"][name] = value
    return out


def test_the_committed_log_prints_the_bytes_the_record_records():
    """The raw output beside the record is evidence only while the two agree.

    `docs/rollback-drill-results.txt` was committed with #66 and not regenerated
    when #117 rewrote the hosts fixtures and regenerated the record, so it printed
    `f3ae0b09…` for a file that hashes to `afb89570…`. The RPZ block matched,
    which is what made the hosts block look checked.
    """
    log = drill_log()
    assert set(log) == {"hosts", "rpz"}, f"the log has no run for {set(log) ^ {'hosts', 'rpz'}}"
    for backend, steps in log.items():
        assert set(steps) == {"v1", "v2", "revert"}, (
            f"the log's {backend} run records {sorted(steps)} instead of the three steps"
        )
        for generation, entry in steps.items():
            recorded = RECORD["feeds"][backend]["generations"][generation]["sha256"]
            assert entry["feed"] == recorded, (
                f"docs/rollback-drill-results.txt prints {backend} {generation} feed sha256 "
                f"{entry['feed']}, but the record says {recorded} - regenerate the log by running "
                f"scripts/rollback_drill.sh, do not copy the record's values into it"
            )
            if backend == "hosts":
                local = RECORD["local_exception_copy_sha256"]["hosts"][generation]["sha256"]
                assert entry["local"] == local, (
                    f"docs/rollback-drill-results.txt prints {backend} {generation} local copy "
                    f"sha256 {entry['local']}, but the record says {local}"
                )
            else:
                assert entry["local"] is None, "the RPZ log grew a local copy line the drill never prints"


def test_the_committed_log_answers_are_the_ones_the_record_recorded():
    """Every probe in the log is the recorded observation, not a hand-typed one."""
    log = drill_log()
    probes = {"blocked-one", "blocked-two", "blocked-three", "unrelated", "excepted"}
    for backend, steps in log.items():
        for generation, entry in steps.items():
            assert set(entry["answers"]) == probes, (
                f"the log's {backend} {generation} line answers {sorted(entry['answers'])}"
            )
            for probe, value in entry["answers"].items():
                recorded = observed(backend, generation, probe)
                assert value == recorded, (
                    f"docs/rollback-drill-results.txt records {backend} {generation} {probe}={value}; "
                    f"the record says {recorded}"
                )


def test_the_committed_log_names_the_run_it_came_from():
    """A log without its command and revision cannot be reproduced or dated."""
    head = DRILL_LOG.read_text(encoding="utf-8").splitlines()[:3]
    assert head and head[0].startswith("# Verified run "), (
        "docs/rollback-drill-results.txt does not open with the run it records"
    )
    assert RECORD["drill_utc"] in head[0], (
        f"the log's header does not carry the record's drill_utc {RECORD['drill_utc']}"
    )
    assert RECORD["recorded_on_revision"] in head[0], (
        f"the log's header does not carry the record's revision {RECORD['recorded_on_revision']}"
    )
    assert "scripts/rollback_drill.sh" in head[1], "the log does not name the command that produced it"
