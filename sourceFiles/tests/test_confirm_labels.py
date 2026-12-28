"""A red confirmation box says what it does: "Delete" is only the default."""

import ast
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent


def unnamed_boxes():
    """(file, title) of every red box that keeps the default "Delete"."""
    for path in sorted(SOURCE.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "attr", "") == "_confirm"):
                continue
            named = {k.arg: ast.unparse(k.value) for k in node.keywords}
            if "ok_text" not in named and named.get("danger") != "False":
                yield path.name, ast.unparse(node.args[0]).strip("f'\"")


def test_only_a_deletion_says_delete():
    boxes = list(unnamed_boxes())
    assert boxes, "no box found: this test looks in the wrong place"
    assert [b for b in boxes if not b[1].startswith("Delete")] == []
