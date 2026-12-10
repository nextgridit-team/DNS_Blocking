"""Every file a subscriber can fetch is replaced, never rewritten in place.

A published list is fetched straight from the repository, so a writer that
truncates in place serves a half-written feed for as long as the write takes and
forever if the run is killed midway. `generator.py` and `generate_twisted.py`
learned that for their feeds; the hardening, tunneling, docs and validation
writers still opened their targets directly (#77).

Two things are pinned here: the behaviour of the swap (a failed render leaves the
previous bytes in place, and no temporary file survives), and the absence of any
other write path in the scripts that publish.
"""

import ast
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_active_impersonation  # noqa: E402
import generate_repo_docs  # noqa: E402
import generate_twisted  # noqa: E402
import generator  # noqa: E402
import tunneling  # noqa: E402
import validate_lists  # noqa: E402

#: Every module that writes something under a published tree.
PUBLISHING_MODULES = (
    "generator.py",
    "generate_twisted.py",
    "generate_active_impersonation.py",
    "generate_repo_docs.py",
    "tunneling.py",
    "validate_lists.py",
)
MODULES = {
    "generator.py": generator,
    "generate_twisted.py": generate_twisted,
    "generate_active_impersonation.py": generate_active_impersonation,
    "generate_repo_docs.py": generate_repo_docs,
    "tunneling.py": tunneling,
    "validate_lists.py": validate_lists,
}


def function_source(module, name: str) -> str:
    return ast.get_source_segment(
        Path(module.__file__).read_text(encoding="utf-8"),
        next(
            node
            for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body
            if isinstance(node, ast.FunctionDef) and node.name == name
        ),
    )


@pytest.mark.parametrize("relative", PUBLISHING_MODULES)
def test_each_publishing_module_ships_the_swap(relative):
    module = MODULES[relative]
    assert hasattr(module, "atomic_write_text"), relative


def test_the_copies_do_not_drift():
    """Six copies of ten lines is acceptable; six *different* copies is not."""
    bodies = {relative: function_source(MODULES[relative], "atomic_write_text") for relative in PUBLISHING_MODULES}
    signatures = {relative: body.split('"""')[0] for relative, body in bodies.items()}
    assert len(set(signatures.values())) == 1, signatures

    implementations = {relative: body.split('"""', 2)[-1].strip() for relative, body in bodies.items()}
    assert len(set(implementations.values())) == 1, implementations


@pytest.mark.parametrize("relative", PUBLISHING_MODULES)
def test_a_failed_render_leaves_the_previous_file_intact(relative, tmp_path, monkeypatch):
    module = MODULES[relative]
    target = tmp_path / "services" / "recommended" / "home_safe.txt"
    target.parent.mkdir(parents=True)
    target.write_text("0.0.0.0 previous.example\n", encoding="utf-8")

    def explode(*args, **kwargs):
        raise OSError("disk full while rendering")

    monkeypatch.setattr(Path, "write_text", explode)
    with pytest.raises(OSError):
        module.atomic_write_text(target, "0.0.0.0 replacement.example\n")
    monkeypatch.undo()

    assert target.read_text(encoding="utf-8") == "0.0.0.0 previous.example\n"
    assert not list(target.parent.glob(".*.tmp")), "a failed render must not leave a temporary file"


@pytest.mark.parametrize("relative", PUBLISHING_MODULES)
def test_a_successful_write_replaces_the_whole_file_and_leaves_no_temporary(relative, tmp_path):
    module = MODULES[relative]
    target = tmp_path / "rpz" / "lists" / "demo.rpz"
    target.parent.mkdir(parents=True)
    target.write_text("old.example CNAME .\n", encoding="utf-8")

    module.atomic_write_text(target, "new.example CNAME .\n")

    assert target.read_text(encoding="utf-8") == "new.example CNAME .\n"
    assert not list(target.parent.glob(".*.tmp"))


#: Calls that replace a file's contents in place, whatever they are spelled.
WRITE_METHODS = {"write_text", "write_bytes"}
#: ``shutil`` helpers copy over the destination rather than swapping it in.
COPY_FUNCTIONS = {"copy", "copy2", "copyfile", "move", "copytree"}
#: Any of these in an open mode truncates or appends to the live file.
WRITING_MODE_CHARS = {"w", "a", "x", "+"}
#: ``os.open`` flags that produce a writable descriptor.
WRITING_OS_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def _constant_string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _open_modes(node: ast.Call, function: str) -> list:
    """The mode strings passed to an open call, positional or keyword."""
    modes = [
        _constant_string(keyword.value)
        for keyword in node.keywords
        if keyword.arg == "mode"
    ]
    # ``open(path, "w")`` takes the mode second; ``path.open("w")`` first.
    positional = node.args[1:] if function == "open" else node.args
    modes += [_constant_string(argument) for argument in positional]
    return [mode for mode in modes if mode]


def _is_os_writing_open(node: ast.Call) -> bool:
    for argument in ast.walk(node):
        if isinstance(argument, ast.Attribute) and argument.attr.startswith(WRITING_OS_FLAGS):
            return True
    return False


def write_calls_in_source(source: str) -> list:
    """Return (function, line) for every in-place write call in ``source``.

    Mutating a published file is a bug however it is spelled, so the detector
    covers the spellings that reach a file without going through the swap:
    ``Path.write_text``/``write_bytes``, builtin and ``Path.open`` with a
    truncating mode, ``shutil`` copy helpers, and raw ``os`` writes.
    """
    tree = ast.parse(source)
    offenders = []

    class Visitor(ast.NodeVisitor):
        def __init__(self):
            self.function = ""

        def visit_FunctionDef(self, node):
            previous, self.function = self.function, node.name
            if node.name != "atomic_write_text":
                self.generic_visit(node)
            self.function = previous

        def visit_Call(self, node):
            target = node.func
            attribute = target.attr if isinstance(target, ast.Attribute) else ""
            name = attribute or (target.id if isinstance(target, ast.Name) else "")
            receiver = target.value.id if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) else ""
            hit = False
            if attribute in WRITE_METHODS or name in COPY_FUNCTIONS:
                hit = True
            elif name == "open":
                if receiver == "os":
                    hit = _is_os_writing_open(node)
                else:
                    modes = _open_modes(node, "open" if not receiver else "method")
                    hit = any(set(mode) & WRITING_MODE_CHARS for mode in modes)
            elif receiver == "os" and name in {"write", "pwrite", "truncate"}:
                hit = True
            if hit:
                offenders.append((self.function, node.lineno))
            self.generic_visit(node)

    Visitor().visit(tree)
    return offenders


def writes_in(relative: str) -> list:
    """Return (function, line) for every direct write call outside the swap."""
    return write_calls_in_source((REPO_ROOT / "scripts" / relative).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "source",
    [
        "def f(p):\n    p.write_text('x')\n",
        "def f(p):\n    p.write_bytes(b'x')\n",
        "def f(p):\n    with open(p, 'w') as handle:\n        handle.write('x')\n",
        "def f(p):\n    with open(p, mode='a') as handle:\n        handle.write('x')\n",
        "def f(p):\n    with p.open('r+') as handle:\n        handle.write('x')\n",
        "def f(p):\n    with p.open(mode='w+b') as handle:\n        handle.write('x')\n",
        "def f(p):\n    shutil.copyfile(src, p)\n",
        "def f(p):\n    shutil.copy(src, p)\n",
        "def f(p):\n    os.write(handle, b'x')\n",
        "def f(p):\n    handle = os.open(p, os.O_WRONLY | os.O_CREAT)\n",
    ],
)
def test_the_detector_sees_every_way_to_clobber_a_published_file(source):
    assert write_calls_in_source(source), source


@pytest.mark.parametrize(
    "source",
    [
        "def f(p):\n    return p.read_text()\n",
        "def f(p):\n    with open(p) as handle:\n        return handle.read()\n",
        "def f(p):\n    with p.open('rb') as handle:\n        return handle.read()\n",
        "def f(p):\n    return atomic_write_text(p, 'x')\n",
        "def f(p):\n    return os.path.exists(p)\n",
    ],
)
def test_the_detector_leaves_reads_alone(source):
    assert not write_calls_in_source(source), source



@pytest.mark.parametrize("relative", PUBLISHING_MODULES)
def test_no_published_file_is_written_in_place(relative):
    offenders = writes_in(relative)
    assert not offenders, (
        f"scripts/{relative} writes directly at {offenders}; published files must go "
        "through atomic_write_text so a killed run cannot leave a partial feed"
    )


def test_the_swap_is_what_makes_a_partial_file_impossible(tmp_path, monkeypatch):
    """The temporary file is written first, so the target is only ever complete."""
    target = tmp_path / "security" / "lists" / "demo.txt"
    seen = []
    real_replace = generator.os.replace

    def record(source, destination):
        seen.append((Path(source).name, Path(destination).name, Path(source).read_text(encoding="utf-8")))
        return real_replace(source, destination)

    monkeypatch.setattr(generator.os, "replace", record)
    generator.atomic_write_text(target, "0.0.0.0 example.com\n")

    assert seen == [(".demo.txt.tmp", "demo.txt", "0.0.0.0 example.com\n")]
    assert target.read_text(encoding="utf-8") == "0.0.0.0 example.com\n"


def test_the_tunnel_outputs_are_written_through_the_swap(tmp_path, monkeypatch):
    """The per-provider writer is the one that previously streamed into the target."""
    calls = []
    monkeypatch.setattr(tunneling, "atomic_write_text", lambda path, content: calls.append((Path(path).name, content)))

    tunneling.write_aggregated(tmp_path / "tunneling" / "vpns.txt", {"b.example", "a.example"})

    assert calls == [("vpns.txt", "a.example\nb.example\n")]


def test_a_row_with_no_domains_keeps_its_published_paths_live(tmp_path):
    """A skipped target must not take its previously published files with it."""
    base = tmp_path / "hardening" / "active_impersonation"
    (base / "lists").mkdir(parents=True)
    keep = base / "lists" / "coinbase.txt"
    keep.write_text("previous\n", encoding="utf-8")

    module = generate_active_impersonation
    calls = []
    original = module.prune_stale_published_files

    def record(directories, keep_paths):
        calls.append((tuple(directories), set(keep_paths)))
        return original(directories, keep_paths)

    module.prune_stale_published_files = record
    try:
        module.write_blocklist_outputs(
            base,
            "2026-12-10 00:00:00 UTC",
            [{"name": "Coinbase", "service_id": "coinbase", "blocklist_domains": [], "review_queue_domains": []}],
        )
    finally:
        module.prune_stale_published_files = original

    assert calls, "the run must prune rather than delete the tree up front"
    written = calls[0][1]
    assert keep not in {path.resolve() for path in written}


def test_the_published_tree_is_never_emptied_before_the_writes(tmp_path, monkeypatch):
    """A kill between the old rmtree and the writes committed empty feed dirs."""
    base = tmp_path / "hardening" / "active_impersonation"
    published = base / "lists" / "coinbase.txt"
    published.parent.mkdir(parents=True)
    published.write_text("previous\n", encoding="utf-8")
    seen = []

    def explode(*args, **kwargs):
        seen.append(published.exists())
        raise OSError("killed mid-run")

    module = generate_active_impersonation
    monkeypatch.setattr(module, "write_hosts_blocklist", explode)
    with pytest.raises(OSError):
        module.write_blocklist_outputs(
            base,
            "2026-12-10 00:00:00 UTC",
            [{"name": "Coinbase", "service_id": "coinbase", "blocklist_domains": ["a.example"], "review_queue_domains": []}],
        )

    assert seen == [True], "the previous file was deleted before the replacement was rendered"
    assert published.read_text(encoding="utf-8") == "previous\n"


def test_a_crashed_run_leaves_nothing_the_publisher_would_commit(tmp_path):
    """The workflows stage their trees with `git add <dir>/`; a temp must not ride along."""
    root = tmp_path
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text((REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")

    target = root / "services" / "recommended" / "home_safe.txt"
    generator.atomic_write_text(target, "0.0.0.0 example.com\n")
    stale = target.with_name(f".{target.name}.tmp")
    stale.write_text("half", encoding="utf-8")

    result = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert ".home_safe.txt.tmp" not in result.stdout, result.stdout
    check = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", str(stale)],
        capture_output=True,
        text=True,
    )
    assert check.returncode == 0, "a leftover swap file must be ignored by git"


def test_pruning_after_the_writes_does_not_eat_the_writes(tmp_path):
    """Prune must be handed the paths it just produced, not an empty set."""
    base = tmp_path / "hardening" / "active_impersonation"
    base.mkdir(parents=True)
    stale = base / "lists" / "retired.txt"
    stale.parent.mkdir(parents=True)
    stale.write_text("retired\n", encoding="utf-8")

    module = generate_active_impersonation
    module.write_blocklist_outputs(
        base,
        "2026-12-10 00:00:00 UTC",
        [{"name": "Microsoft", "service_id": "microsoft", "blocklist_domains": ["m.example"], "review_queue_domains": []}],
    )

    assert (base / "lists" / "microsoft.txt").read_text(encoding="utf-8").count("m.example") == 1
    assert (base / "lists" / "microsoft.rpz").exists()
    assert (base / "categories" / "active_impersonation.txt").exists()
    assert (base / "review_queue" / "review_candidates.txt").exists()
    assert not stale.exists(), "a file the run no longer produces must still be pruned"
