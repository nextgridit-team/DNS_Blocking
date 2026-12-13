#!/usr/bin/env python3
"""Say which published feed carries a name, so a false-positive report is checkable.

Every wrongly-blocked report needs the same first fact: which file blocks it. Without
it the report lands on whoever answers the issue, and the fix is either a change to
``scripts/custom_domains.json`` here or a correction upstream — two different owners.

This reads the published trees (or any git revision of them) and answers with the
layer, the feed file, the feed's own title and category, and whether the name is one
the generator authored. Offline: no DNS, no network, no resolver.

    python3 scripts/explain_domain.py example.com
    python3 scripts/explain_domain.py www.example.com --ref origin/main
    python3 scripts/explain_domain.py example.com --json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, Set, Tuple

#: Trees that carry published blocklists, in the order a report should be read.
LAYERS: Tuple[str, ...] = ("services", "security", "rpz", "hardening")

#: Suffixes a published feed can have.
FEED_SUFFIXES: Tuple[str, ...] = (".txt", ".rpz")

#: Blocking forms in use: hosts lines, and RPZ records that point the name at ".".
HOSTS_ALIASES: Set[str] = {"0.0.0.0", "127.0.0.1", "::", "::1"}
RPZ_RECORD = re.compile(r"^(?P<name>\S+)\s+(?:\d+\s+)?(?:IN\s+)?CNAME\s+\.\s*$", re.IGNORECASE)
RPZ_POLICY = re.compile(r"^(?P<name>\S+)\s+(?:IN\s+)?(?:A|AAAA)\s+\.", re.IGNORECASE)

GENERATOR_CONFIG = Path("scripts/custom_domains.json")


@dataclass
class Entry:
    name: str
    line: str
    kind: str  # "hosts" or "rpz"


@dataclass
class Hit:
    name: str
    layer: str
    feed: str
    kind: str
    line: str
    title: str = ""
    category: str = ""
    matched_via: str = ""

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "layer": self.layer,
            "feed": self.feed,
            "format": self.kind,
            "entry": self.line.strip(),
            "title": self.title,
            "category": self.category,
            "matched_via": self.matched_via,
        }


@dataclass
class Answer:
    domain: str
    candidates: List[str] = field(default_factory=list)
    hits: List[Hit] = field(default_factory=list)
    generator_services: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.hits and self.generator_services:
            return "generated-here"
        if self.hits:
            return "upstream-feed"
        return "not-published"

    def as_dict(self) -> dict:
        return {
            "domain": self.domain,
            "candidates": list(self.candidates),
            "verdict": self.verdict,
            "generator_services": list(self.generator_services),
            "hits": [hit.as_dict() for hit in self.hits],
        }


def normalise_domain(value: str) -> str:
    """Trim what people paste into a report: scheme, path, port, trailing dot, case."""
    text = value.strip().lower()
    text = re.sub(r"^[a-z]+://", "", text)
    text = text.split("/", 1)[0].split("@")[-1]
    text = text.split(":", 1)[0]
    text = text.strip(".")
    return text


def parent_candidates(domain: str) -> List[str]:
    """The name itself, then every shorter suffix — blocking is by registrable domain."""
    labels = domain.split(".")
    names = [domain]
    for index in range(1, len(labels) - 1):
        names.append(".".join(labels[index:]))
    return names


def parse_entry(line: str) -> Optional[Entry]:
    """Return the blocked name in one published line, ignoring headers and blanks."""
    stripped = line.strip()
    if not stripped or stripped[0] in "#;" or stripped.startswith("@"):
        return None
    fields = stripped.split()
    if fields[0] in HOSTS_ALIASES and len(fields) >= 2:
        return Entry(fields[1].lower().strip("."), stripped, "hosts")
    record = RPZ_RECORD.match(stripped) or RPZ_POLICY.match(stripped)
    if record:
        return Entry(record.group("name").lower().strip("."), stripped, "rpz")
    return None


def feed_metadata(lines: Sequence[str]) -> Tuple[str, str]:
    """Return (title, category) from a feed's own header, both blank when absent."""
    title = category = ""
    for line in lines:
        if not line.startswith("#"):
            break
        if not title and not line.startswith("# Generated") and not line.startswith("# Format"):
            title = line.lstrip("# ").strip()
        match = re.match(r"#\s*Category:\s*(\S+)", line)
        if match and not category:
            category = match.group(1)
    return title, category


def feed_files(root: Path) -> Iterator[Path]:
    for layer in LAYERS:
        layer_root = root / layer
        if not layer_root.is_dir():
            continue
        for path in sorted(layer_root.rglob("*")):
            if path.is_file() and path.suffix in FEED_SUFFIXES:
                yield path


def hits_in_tree(root: Path, candidates: Sequence[str]) -> List[Hit]:
    wanted = set(candidates)
    hits: List[Hit] = []
    for path in feed_files(root):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        matched: List[Hit] = []
        for line in lines:
            entry = parse_entry(line)
            if entry is not None and entry.name in wanted:
                matched.append(
                    Hit(
                        name=entry.name,
                        layer=path.parts[0],
                        feed=str(path.relative_to(root)),
                        kind=entry.kind,
                        line=line,
                    )
                )
        if matched:
            title, category = feed_metadata(lines)
            for hit in matched:
                hit.title, hit.category = title, category
            hits.extend(matched)
    return hits


def hits_in_ref(ref: str, candidates: Sequence[str], cwd: Optional[Path] = None) -> List[Hit]:
    """Same answer for a git revision, without checking it out."""
    arguments = ["grep", "-n", "-I", "-F"]
    for candidate in candidates:
        arguments.extend(["-e", candidate])
    arguments.extend([ref, "--", *LAYERS])
    done = subprocess.run(
        ["git", *arguments],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode not in (0, 1):
        message = done.stderr.strip().splitlines()
        raise RuntimeError(message[-1] if message else f"git grep exited {done.returncode}")

    wanted = set(candidates)
    hits: List[Hit] = []
    metadata: dict = {}
    prefix = f"{ref}:"
    for raw in done.stdout.splitlines():
        if not raw.startswith(prefix):
            continue
        rest = raw[len(prefix):]
        # ref:path:lineno:content — path cannot contain ':', and neither can a ref we pass.
        path, _, remainder = rest.partition(":")
        _, _, content = remainder.partition(":")
        entry = parse_entry(content)
        if entry is None or entry.name not in wanted:
            continue  # substring hit such as evil-example.com for example.com
        if path not in metadata:
            header = subprocess.run(
                ["git", "show", f"{ref}:{path}"],
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                check=False,
            )
            metadata[path] = feed_metadata(header.stdout.splitlines()[:12])
        title, category = metadata[path]
        hits.append(
            Hit(
                name=entry.name,
                layer=path.split("/", 1)[0],
                feed=path,
                kind=entry.kind,
                line=content,
                title=title,
                category=category,
            )
        )
    return hits


def generator_services(root: Path, candidates: Sequence[str]) -> List[str]:
    """Service keys whose configured domains include one of the candidate names."""
    path = root / GENERATOR_CONFIG
    if not path.is_file():
        return []
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    wanted = set(candidates)
    keys = []
    for key, definition in config.items():
        domains = definition.get("domains") if isinstance(definition, dict) else None
        if not domains:
            continue
        if wanted.intersection(normalise_domain(domain) for domain in domains if domain):
            keys.append(key)
    return keys


def explain(
    domain: str,
    root: Path = Path("."),
    ref: Optional[str] = None,
    cwd: Optional[Path] = None,
) -> Answer:
    name = normalise_domain(domain)
    candidates = parent_candidates(name)
    answer = Answer(domain=name, candidates=candidates)
    answer.hits = hits_in_ref(ref, candidates, cwd) if ref else hits_in_tree(root, candidates)
    for hit in answer.hits:
        hit.matched_via = hit.name
    # A subdomain report is answered by its parent: say so, or the reader thinks the
    # exact name was found in the feed.
    for hit in answer.hits:
        if hit.name != name:
            hit.matched_via = f"parent {hit.name}"
    answer.generator_services = generator_services(root, candidates)
    return answer


def render(answer: Answer, ref: Optional[str]) -> str:
    subject = f"{answer.domain} (in {ref})" if ref else answer.domain
    lines = [f"{subject}"]
    if not answer.hits:
        lines.append(
            "  not in any published feed under services/, security/, rpz/ or hardening/ "
            "at the revision checked"
        )
        lines.append(
            "  → it may be blocked by an upstream list you added in your own resolver, "
            "by a wildcard above it, or it may not be blocked at all"
        )
        return "\n".join(lines)

    lines.append(f"  blocked by {len(answer.hits)} published entr{'y' if len(answer.hits) == 1 else 'ies'}:")
    for hit in answer.hits:
        where = f"{hit.feed}"
        detail = " / ".join(part for part in (hit.title, hit.category) if part)
        via = "" if hit.matched_via == answer.domain else f"  [via {hit.matched_via}]"
        lines.append(f"  - {where}{via}")
        lines.append(f"      {hit.line.strip()}" + (f"   ({detail})" if detail else ""))
    if answer.generator_services:
        lines.append(
            "  origin: you own it — listed under "
            + ", ".join(answer.generator_services)
            + f" in {GENERATOR_CONFIG}; remove it there in a pull request"
        )
    else:
        lines.append(
            "  origin: an upstream list — fix it at the source, or except it in your own "
            "resolver; removing it here would be overwritten by the next publish"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("domain", nargs="+", help="domain to explain; may be repeated")
    parser.add_argument("--root", default=".", help="repository root to read (default: .)")
    parser.add_argument(
        "--ref",
        help="read the feeds from this git revision instead of the working tree (e.g. origin/main)",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON instead of prose")
    args = parser.parse_args(argv)

    root = Path(args.root)
    answers = []
    for domain in args.domain:
        try:
            answers.append(explain(domain, root=root, ref=args.ref))
        except RuntimeError as error:
            print(f"{domain}: cannot read the revision ({error})", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps([answer.as_dict() for answer in answers], indent=2, sort_keys=True))
    else:
        for answer in answers:
            print(render(answer, args.ref))
    # Non-zero only when the repository cannot be read; "not published" is an answer,
    # not an error, and a report script must not fail the reporter's shell.
    return 0


if __name__ == "__main__":
    sys.exit(main())
