"""Every header line a subscriber downloads must be explained on the page.

The publisher stamps a comment block at the top of every file it writes, and the
subscriber reads that block first: the build stamp, the format, and — since
provenance moved into the bytes — the upstream the names came from. A line nobody
explains is a line the reader has to guess at, worst where it matters most:
`Source:` is a URL they must not share blindly, `Dropped:` says the file is short
of the count printed above it.

The vocabulary is *derived from the shipped tree*, not from a list someone
remembers to update, so a header line added to the generator fails here until the
product page explains it.

Scope: files the publisher stamped with `Generated:`. `PUBLISHING_POLICY.md` names
five generated roots, and only four of them are written by our build — `tunneling/`
holds prepared third-party lists that keep their upstream's own `Type:` /
`Updated …:` header and that our generator never rewrites. Scoping by the stamp
rather than by a folder list means a *new* publisher-written tree is covered the
day it appears, while harvested data is left to the README that documents it.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
INVENTORY = REPO_ROOT / "feed_inventory.json"

sys.path.insert(0, str(REPO_ROOT / "tests"))
from test_repo_size_policy import GENERATED_ROOTS  # noqa: E402  (the policy's own root list)

HEADER_SCAN_LINES = 12
STAMP_SCAN_LINES = 4
KEY_LINE = re.compile(r"^(?:#|;)\s*(?P<key>[A-Za-z][^:]{0,48}):")

#: `README.md` must name each header key exactly as it appears in the files.
DOCUMENTED = {
    "Generated",
    "Format",
    "Source",
    "Category",
    "Included categories",
    "Original domains (before deduplication)",
    "Dropped",
    "Purpose",
    "Seed domains",
    "Entries",
}


#: Header keys whose `README.md` row scopes them to *some* lists rather than the
#: whole tree. The row is a claim about which files carry the line, so it is
#: measured against the files: a layer that ships the key and is left out of the
#: row is the same defect as a row naming a layer that ships nothing.
SCOPED_KEYS = ("Source", "Category")

#: How the rows name a layer: by the directory its per-source lists sit in.
LAYER_LISTS_PATH = re.compile(r"\b(?P<layer>[a-z_]+)/lists/")


def published_files() -> list:
    """Files our publisher wrote: those it stamped with a `Generated:` line."""
    found = []
    for root in GENERATED_ROOTS:
        for pattern in ("**/*.txt", "**/*.rpz"):
            for path in (REPO_ROOT / root).glob(pattern):
                if not path.is_file():
                    continue
                head = path.read_text(encoding="utf-8", errors="replace").splitlines()[:STAMP_SCAN_LINES]
                if any("Generated:" in line for line in head):
                    found.append(path)
    return sorted(found)


def header_keys() -> set:
    keys = set()
    for path in published_files():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]:
            match = KEY_LINE.match(line)
            if match:
                keys.add(match.group("key").strip())
    return keys


def test_the_scan_covers_every_feed_the_publisher_inventories():
    """A published feed the scan cannot see is a header nobody checks."""
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    rows = inventory["feeds"] if isinstance(inventory, dict) else inventory
    inventoried = {row["path"] for row in rows}

    scanned = {path.relative_to(REPO_ROOT).as_posix() for path in published_files()}
    unscanned = sorted(inventoried - scanned)

    assert not unscanned, (
        f"{len(unscanned)} inventoried feed(s) carry no `Generated:` stamp and so are outside this "
        f"check, e.g. {unscanned[:5]}"
    )


def test_the_tree_publishes_only_header_lines_this_test_knows_about():
    observed = header_keys()

    unexpected = observed - DOCUMENTED
    assert not unexpected, (
        f"the publisher emits header line(s) no reader is told about: {sorted(unexpected)} - "
        f"document them in README.md and add them to DOCUMENTED"
    )


def test_every_published_header_line_is_explained_on_the_product_page():
    text = README.read_text(encoding="utf-8")

    missing = sorted(key for key in header_keys() if f"`{key}:" not in text)
    assert not missing, f"README.md never explains header line(s): {missing}"


def fenced_blocks(text: str) -> list:
    return re.findall(r"```[a-z]*\n(.*?)```", text, re.S)


def header_block(text: str, must_contain: str) -> str:
    for block in fenced_blocks(text):
        if must_contain in block:
            return block
    raise AssertionError(f"README.md has no header example containing {must_contain!r}")


def test_the_page_shows_a_service_header_not_only_a_bundle_header():
    """A bundle's header cannot teach a reader what `Source:` means."""
    text = README.read_text(encoding="utf-8")

    assert "`Source:`" in text
    assert "`Category:`" in text
    example = header_block(text, "# Source:")
    # The example must be synthetic, not a copy of a file that moves every build.
    assert "example.invalid" in example
    assert "nextgridit-team/DNS_Blocking" not in example


def test_the_page_shows_an_opt_in_hardening_header():
    """The hardening layer's header is the one a cautious reader meets first."""
    text = README.read_text(encoding="utf-8")

    for key in ("`Purpose:`", "`Seed domains:`", "`Entries:`"):
        assert key in text, f"README.md never explains {key}, which the hardening lists ship"
    example = header_block(text, "# Seed domains:")
    assert "exact hostnames preserved" in example
    assert ".example" in example  # RFC 2606 reserved, so nothing here can rot


def test_the_page_says_the_generated_stamp_is_ours_not_the_upstream_s():
    """The one claim that stops a reader treating `Generated:` as upstream health."""
    text = README.read_text(encoding="utf-8")

    assert "our clock, not the upstream's" in text


def ships_key(path: Path, key: str) -> bool:
    """True when this published file's header carries a `<key>:` line."""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]:
        match = KEY_LINE.match(line)
        if match and match.group("key").strip() == key:
            return True
    return False


def layers_shipping(key: str) -> set:
    """Top-level layer of every published file whose header carries `key:`."""
    return {path.relative_to(REPO_ROOT).parts[0] for path in published_files() if ships_key(path, key)}


def readme_table_row(text: str, key: str) -> str:
    match = re.search(rf"^\|\s*`{re.escape(key)}:`\s*\|(?P<row>.*)\|\s*$", text, re.M)
    assert match, f"README.md has no `{key}:` table row to scope-check"
    return match.group("row")


def test_each_scoped_header_row_names_exactly_the_layers_that_ship_it():
    """A row that narrows a key to `services/` misleads the reader of every other tree.

    `Source:` once read "service lists only" and `Category:` "service and hardening
    lists", while `security/lists/**` and `rpz/lists/**` ship both keys on every
    per-source file. A reader opening `rpz/lists/malware/threatfox.rpz` then meets a
    line the page implies should not be there.
    """
    text = README.read_text(encoding="utf-8")

    for key in SCOPED_KEYS:
        shipping = layers_shipping(key)
        row = readme_table_row(text, key)
        named = {match.group("layer") for match in LAYER_LISTS_PATH.finditer(row)}

        missing = sorted(shipping - named)
        assert not missing, (
            f"README.md scopes `{key}:` to {sorted(named) or 'no named layer'}, but "
            f"{len(missing)} layer(s) outside that row ship the line: {missing} - "
            f"name their `lists/` paths in the `{key}:` row"
        )
        surplus = sorted(named - shipping)
        assert not surplus, (
            f"README.md's `{key}:` row names layer(s) that ship no `{key}:` line at all: "
            f"{surplus} - the row is a claim about the bytes"
        )


def retained_rows() -> list:
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    rows = inventory["feeds"] if isinstance(inventory, dict) else inventory
    return [row for row in rows if row.get("retained_since")]


def test_the_page_does_not_claim_a_retained_file_names_its_upstream():
    """A claim about frozen bytes has to be measured against the frozen bytes.

    The `Source:` row once said a retained file "keeps the URL that failed - the
    locator worth re-checking is in the file itself". All six retained files were
    frozen before the header existed and carry no `Source:` line at all, so the
    page sent a reader looking inside a downloaded file for something only the
    inventory records.
    """
    text = README.read_text(encoding="utf-8")
    without_source = []
    for row in retained_rows():
        path = REPO_ROOT / row["path"]
        head = path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]
        if not any(line.startswith(("# Source:", "; Source:")) for line in head):
            without_source.append(row["path"])

    if not without_source:
        return  # every retained file names its upstream, so the stronger claim holds
    assert "keeps the URL that failed" not in text, (
        "README.md says a retained file carries the upstream that failed, but "
        f"{len(without_source)} retained file(s) carry no `Source:` line: {without_source[:3]}"
    )
    assert "`feed_inventory.json`" in text, (
        "README.md does not tell the reader where a retained feed's upstream is recorded"
    )


def test_the_page_does_not_claim_every_hardening_list_names_its_seeds():
    """The aggregate and active-impersonation lists have no seeds; say which do."""
    text = README.read_text(encoding="utf-8")
    hard = [row for row in published_files() if row.relative_to(REPO_ROOT).parts[0] == "hardening"]
    seedless = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in hard
        if not any(
            line.startswith(("# Seed domains:", "; Seed domains:"))
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]
        )
    ]

    if not seedless:
        return
    assert "aggregate `hardening/categories/brand_impersonation.txt`" in text, (
        f"{len(seedless)} hardening file(s) name no seeds ({seedless[:3]}), and README.md does not "
        f"tell the reader which hardening files are seedless"
    )


BUNDLE_DIR = REPO_ROOT / "services" / "recommended"


def bundle_categories() -> dict:
    """`{bundle file: set of merged groups}` read from each bundle's own header."""
    out = {}
    for path in sorted(BUNDLE_DIR.glob("*.txt")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]:
            if "Included categories:" in line:
                out[path.name] = {part.strip() for part in line.split(":", 1)[1].split(",") if part.strip()}
                break
    return out


def test_the_bundle_example_does_not_pin_a_category_list():
    """A category list copied into the page goes stale the next time a bundle is tuned.

    The example header read `# Included categories: abuse, adult, malware,
    phishing` while `Home Safe` shipped eight groups and carried no `adult` at
    all - so a reader was told the everyday bundle blocks adult content, which it
    does not. The line has to stay a shape, not an answer.
    """
    text = README.read_text(encoding="utf-8")

    example = header_block(text, "# Home Safe")
    lines = [line for line in example.splitlines() if "Included categories:" in line]
    assert lines, "README.md's bundle example no longer shows an `Included categories:` line"
    assert any(mark in lines[0] for mark in ("…", "...")), (
        "README.md's bundle example pins a concrete category list "
        f"({lines[0]!r}); elide it - the shipped bundles and their groups are "
        f"the answer: {bundle_categories()}"
    )


def test_the_page_sends_adult_blocking_to_a_bundle_that_carries_it():
    """The page's 'this bundle has no adult' claim is measured against the bundles."""
    categories = bundle_categories()
    assert "home_safe.txt" in categories and "family.txt" in categories, categories
    assert "adult" not in categories["home_safe.txt"], (
        f"Home Safe now merges adult; README.md says it does not: {sorted(categories['home_safe.txt'])}"
    )
    assert "adult" in categories["family.txt"], (
        f"README.md sends adult blocking to `Family`, but Family does not merge adult: "
        f"{sorted(categories['family.txt'])}"
    )

    text = README.read_text(encoding="utf-8")
    example = header_block(text, "# Home Safe")
    after = text[text.index(example) + len(example):]
    for boundary in ("\nThat is a recommended bundle.", "\n## "):
        if boundary in after:
            after = after[: after.index(boundary)]

    assert "does **not** include adult" in after, (
        "README.md no longer tells the reader that Home Safe excludes adult content"
    )
    assert "`Family`" in after, "README.md does not name the bundle that adds adult content"
    assert "services/categories/adult.txt" in after, (
        "README.md does not name the subscribable adult category list"
    )
