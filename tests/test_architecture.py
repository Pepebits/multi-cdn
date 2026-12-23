"""How the modules of app/ may depend on each other."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _imports() -> dict[str, set[str]]:
    """Module -> modules of app/ it imports, also inside functions; not the ones only for types."""
    files = {}
    for f in (ROOT / "app").rglob("*.py"):
        parts = f.relative_to(ROOT).with_suffix("").parts
        files[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = f
    out = {}
    for module, f in files.items():
        package = module.split(".") if f.name == "__init__.py" else module.split(".")[:-1]
        found, pending = set(), [ast.parse(f.read_text(encoding="utf-8"))]
        while pending:
            node = pending.pop()
            if isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING":
                pending += node.orelse
                continue
            if isinstance(node, ast.Import):
                found |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                base = package[:len(package) - node.level + 1] if node.level else []
                source = ".".join([*base, *([node.module] if node.module else [])])
                found |= {name if (name := f"{source}.{a.name}") in files else source for a in node.names}
            pending += ast.iter_child_nodes(node)
        out[module] = (found & files.keys()) - {module}
    return out


def test_modules_do_not_import_each_other_in_a_circle():
    left = _imports()
    assert left["app.engine.failover"] >= {"app.engine.rules", "app.engine.switching"}  # the reader works
    while free := {m for m, needs in left.items() if not needs & left.keys()}:
        left = {m: needs for m, needs in left.items() if m not in free}
    assert not left, f"import circle among {sorted(left)}"


def test_only_main_imports_the_routes():
    users = {m for m, needs in _imports().items() if any(n.startswith("app.routes") for n in needs)}
    assert {m for m in users if not m.startswith("app.routes")} == {"app.main"}


def test_nothing_imports_the_web_app():
    """The terminal commands must not start the panel's logging and error reporting."""
    assert not {m for m, needs in _imports().items() if "app.main" in needs}
