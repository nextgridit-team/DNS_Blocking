#!/usr/bin/env python3
"""Load published feeds into real resolvers and check the deny/allow pair.

Every other check in this repo reads the feeds as text. This one hands the
published bytes to a real resolver and asks it a question:

* a name that is in the feed must come back blocked (``0.0.0.0`` for a hosts
  file, ``NXDOMAIN`` for an RPZ zone);
* a name that is not in the feed must resolve normally;
* a subdomain of a listed name must still resolve -- the published claim is
  an exact-name match, and this is the only check that runs that claim
  through a resolver instead of a regex.

Two disposable backends are used: ``dnsmasq`` on a private loopback port serving
both the sampled hosts files and the stub answer ("everything else is
198.51.100.9"), and one ``mvance/unbound:1.22.0`` container holding every
published RPZ zone (with ``respip`` first in ``module-config``, because an
``rpz:`` clause without it is a startup failure). The container forwards
everything the zones do not answer to that same dnsmasq, which is how a
subscriber's resolver is simulated without touching a real one: the dnsmasq
must stay up for both phases.

Sampled on purpose: loading all the hosts files would mean tens of millions of
lines. The aggregate feeds plus the first file of every directory are loaded,
and the count that was skipped is reported rather than hidden.

Exit status: 0 every loaded feed answered as advertised, 1 at least one did
not, 2 a backend was unavailable (never reported as a pass).
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
STUB_ADDRESS = "198.51.100.9"
UNRELATED = "unrelated.published-load.example"
#: A label no feed can contain, so "does a subdomain still resolve?" is a real
#: question. Feeds do list www.-prefixed names, so probing www. proves nothing.
PROBE = "published-load-probe"
UNBOUND_IMAGE = "mvance/unbound:1.22.0"


def _free_port(start: int) -> int:
    for port in range(start, start + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError(f"no free port above {start}")


def _dig(port: int, name: str, timeout: int = 3) -> Dict[str, Any]:
    proc = subprocess.run(
        ["dig", "+time=%d" % timeout, "+tries=1", "@127.0.0.1", "-p", str(port), name],
        capture_output=True, text=True,
    )
    status = ""
    answers: List[str] = []
    in_answer = False
    for line in proc.stdout.splitlines():
        if "->>HEADER<<-" in line and "status:" in line:
            status = line.split("status:")[1].split(",")[0].strip()
        if line.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if in_answer:
            if not line.strip():
                in_answer = False
                continue
            fields = line.split()
            if "IN" in fields:
                answers.append(fields[-1])
    return {"name": name, "status": status, "answers": answers, "rc": proc.returncode}


def _first_entry(path: Path, marker: str) -> Optional[str]:
    """First domain-shaped token in a feed, ignoring comments and headers."""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if marker in stripped:
            for token in stripped.split():
                if token not in {"0.0.0.0", "CNAME", "."} and not token.startswith("("):
                    return token.rstrip(".")
    return None


def _sampled_hosts(limit_per_dir: int) -> List[Path]:
    picked: List[Path] = []
    aggregate = REPO_ROOT / "services" / "recommended"
    if aggregate.is_dir():
        picked.extend(sorted(aggregate.glob("*.txt"))[:limit_per_dir])
    for directory in sorted(p for p in (REPO_ROOT / "services").iterdir() if p.is_dir()):
        if directory.name == "recommended":
            continue
        picked.extend(sorted(directory.glob("*.txt"))[:limit_per_dir])
    return picked


def _rpz_files() -> List[Path]:
    return sorted(p for p in (REPO_ROOT / "rpz").rglob("*.rpz"))


def start_stub(files: Sequence[Path]) -> Tuple[Optional[subprocess.Popen], Optional[int]]:
    """Start dnsmasq serving ``files`` plus a stub answer for everything else."""
    if not shutil.which("dnsmasq"):
        return None, None
    port = _free_port(5371)
    hosts_args = ["--addn-hosts=%s" % path for path in files]
    proc = subprocess.Popen(
        ["dnsmasq", "--no-daemon", "--port=%d" % port,
         "--listen-address=127.0.0.1", "--bind-interfaces", "--no-resolv",
         "--address=/#/%s" % STUB_ADDRESS, *hosts_args],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    # A million-line hosts file takes a while to load; wait for the stub answer.
    for _ in range(240):
        if _dig(port, UNRELATED)["answers"]:
            break
        time.sleep(0.5)
    return proc, port


def check_hosts(port: int, files: Sequence[Path]) -> Dict[str, Any]:
    results: Dict[str, Any] = {"port": port, "feeds": []}
    for path in files:
        blocked = _first_entry(path, "0.0.0.0")
        if blocked is None:
            results["feeds"].append({"path": str(path.relative_to(REPO_ROOT)),
                                     "verdict": "no entries"})
            continue
        exact = _dig(port, blocked)
        sub = _dig(port, PROBE + "." + blocked)
        entry = {
            "path": str(path.relative_to(REPO_ROOT)),
            "blocked_name": blocked,
            "exact": exact["answers"],
            "subdomain": sub["answers"],
        }
        entry["verdict"] = (
            "ok" if exact["answers"] == ["0.0.0.0"]
            and sub["answers"] and sub["answers"] != ["0.0.0.0"]
            else "FAILED"
        )
        results["feeds"].append(entry)
    results["unrelated"] = _dig(port, UNRELATED)["answers"]
    return results


def _owners(path: Path) -> Tuple[Optional[str], set]:
    """First CNAME owner in a zone file, plus the set of wildcard owners."""
    first: Optional[str] = None
    wildcards = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "#;@$":
            continue
        owner = stripped.split()[0].rstrip(".")
        if owner.startswith("*."):
            wildcards.add(owner[2:])
        elif first is None:
            first = owner
    return first, wildcards


def check_rpz(files: Sequence[Path], scratch: Path, stub_port: int) -> Dict[str, Any]:
    if not shutil.which("docker"):
        return {"skipped": "docker not installed"}
    zone_dir = scratch / "zones"
    zone_dir.mkdir(parents=True, exist_ok=True)
    clauses: List[str] = []
    for index, path in enumerate(files):
        name = "feed%d" % index
        shutil.copyfile(path, zone_dir / ("%s.rpz" % name))
        clauses.extend(["rpz:", "  name: %s.rpz" % name,
                        "  zonefile: /cfg/zones/%s.rpz" % name])
    port = _free_port(5391)
    conf = scratch / "unbound.conf"
    conf.write_text("\n".join([
        "server:",
        "  interface: 127.0.0.1",
        "  port: %d" % port,
        "  do-daemonize: no",
        "  chroot: \"\"",
        "  username: \"\"",
        "  directory: \"/cfg\"",
        "  verbosity: 0",
        "  do-not-query-localhost: no",
        "  module-config: \"respip validator iterator\"",
        *clauses,
        "forward-zone:",
        "  name: \".\"",
        "  forward-addr: 127.0.0.1@%d" % stub_port,
        "",
    ]), encoding="utf-8")
    container = "dnsb-published-load-%d" % port
    subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    run = subprocess.run(
        ["docker", "run", "-d", "--name", container, "--network", "host",
         "-v", "%s:/cfg" % scratch, "--entrypoint", "/opt/unbound/sbin/unbound",
         UNBOUND_IMAGE, "-c", "/cfg/unbound.conf"],
        capture_output=True, text=True,
    )
    if run.returncode != 0:
        return {"skipped": "unbound container failed to start: %s" % run.stderr.strip()[:200]}
    try:
        results: Dict[str, Any] = {"port": port, "feeds": []}
        for _ in range(240):
            if _dig(port, UNRELATED)["answers"]:
                break
            time.sleep(0.5)
        results["unrelated"] = _dig(port, UNRELATED)["answers"]
        results["zone_loaded"] = _dig(port, UNRELATED)["status"] == "NOERROR"
        for path in files:
            blocked, wildcards = _owners(path)
            if blocked is None:
                results["feeds"].append({"path": str(path.relative_to(REPO_ROOT)),
                                         "verdict": "no entries"})
                continue
            exact = _dig(port, blocked)
            sub = _dig(port, PROBE + "." + blocked)
            entry = {
                "path": str(path.relative_to(REPO_ROOT)),
                "blocked_name": blocked,
                "exact_status": exact["status"],
                "subdomain_status": sub["status"],
                "subdomain_answers": sub["answers"],
            }
            # Two published claims: an exact-name profile blocks only the listed
            # name, a registrable-domain profile also publishes a wildcard for the
            # listed domain's subdomains. Check the claim the file actually makes.
            if blocked in wildcards:
                entry["claim"] = "exact name and its subdomains"
                entry["verdict"] = (
                    "ok" if exact["status"] == "NXDOMAIN" and sub["status"] == "NXDOMAIN"
                    else "FAILED"
                )
            else:
                entry["claim"] = "exact name only"
                entry["verdict"] = (
                    "ok" if exact["status"] == "NXDOMAIN" and sub["answers"]
                    else "FAILED"
                )
            results["feeds"].append(entry)
        return results
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hosts-per-dir", type=int, default=1,
                        help="hosts files to load per directory (default 1)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the scratch directory for inspection")
    args = parser.parse_args(argv)

    hosts_files = _sampled_hosts(args.hosts_per_dir)
    rpz_files = _rpz_files()
    total_hosts = len(list((REPO_ROOT / "services").rglob("*.txt")))
    scratch = Path(tempfile.mkdtemp(prefix="dnsb-published-load-"))
    report: Dict[str, Any] = {
        "hosts_sampled": len(hosts_files),
        "hosts_total": total_hosts,
        "rpz_sampled": len(rpz_files),
    }
    stub = None
    try:
        stub, stub_port = start_stub(hosts_files)
        if stub is None or stub_port is None:
            report["hosts"] = {"skipped": "dnsmasq not installed"}
            report["rpz"] = {"skipped": "no stub upstream to forward to"}
        else:
            report["hosts"] = check_hosts(stub_port, hosts_files)
            report["rpz"] = check_rpz(rpz_files, scratch, stub_port)
    finally:
        if stub is not None:
            stub.terminate()
            try:
                stub.wait(timeout=10)
            except subprocess.TimeoutExpired:
                stub.kill()
        if not args.keep:
            shutil.rmtree(scratch, ignore_errors=True)

    print(json.dumps(report, indent=2, sort_keys=True))
    sections = (report.get("hosts") or {}, report.get("rpz") or {})
    if any(section.get("skipped") for section in sections):
        print("incomplete: a backend was unavailable", file=sys.stderr)
        return 2
    failed = [
        entry for section in sections
        for entry in section.get("feeds", [])
        if entry.get("verdict") == "FAILED"
    ]
    if failed:
        print("FAILED: %d feed(s) did not answer as advertised" % len(failed),
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
