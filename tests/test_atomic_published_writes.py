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


def writes_in(relative: str) -> list:
    """Return (function, line) for every direct write call outside the swap."""
    tree = ast.parse((REPO_ROOT / "scripts" / relative).read_text(encoding="utf-8"))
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
            attribute = node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if attribute in {"write_text", "write_bytes"}:
                offenders.append((self.function, node.lineno))
            elif attribute == "open":
                modes = [
                    keyword.value.value
                    for keyword in node.keywords
                    if keyword.arg == "mode" and isinstance(keyword.value, ast.Constant)
                ]
                modes += [arg.value for arg in node.args[1:] if isinstance(arg, ast.Constant)]
                if any(isinstance(mode, str) and set(mode) & {"w", "a", "x"} for mode in modes):
                    offenders.append((self.function, node.lineno))
            self.generic_visit(node)

    Visitor().visit(tree)
    return offenders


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
