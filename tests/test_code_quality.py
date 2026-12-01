"""Checks of the package's source that need nothing beyond the standard library: every import is
used, every local variable that is assigned is read, only the command line and the wizard print,
no line is longer than 120 characters, indentation has no tab, and every module has a docstring.

The checks read each module of exitwarden/ with the ast module; nothing is imported or run."""

import ast
import io
import os
import tokenize

from tests import support

PACKAGE = os.path.join(support.REPO, "exitwarden")
MAX_LINE = 120
# The modules whose job is to talk to a person on a terminal; everything else logs.
PRINTING = ("__main__.py", "wizard.py")
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def modules():
    """(file name, source text) of every module of the package, by name."""
    found = []
    for name in sorted(os.listdir(PACKAGE)):
        if name.endswith(".py"):
            with open(os.path.join(PACKAGE, name), encoding="utf-8") as f:
                found.append((name, f.read()))
    return found


def _own_nodes(scope):
    """The nodes of a function or module body, without those inside nested functions, lambdas and
    classes, which have scopes of their own."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, _SCOPES):
            stack.extend(ast.iter_child_nodes(node))


def _read_names(scope) -> set:
    """Every name that is read or deleted anywhere in `scope`, nested scopes included: a nested
    function reads the names of the function around it. `x += 1` reads x as well."""
    names = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Load, ast.Del)):
            names.add(node.id)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _exported(tree) -> set:
    """The names that the module lists in __all__."""
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            names |= {e.value for e in getattr(node.value, "elts", []) if isinstance(e, ast.Constant)}
    return names


def unused_imports(tree) -> list:
    """(line, name) of each import that nothing in its scope reads. An import at the top of the
    module counts as used anywhere in it; one inside a function, within that function."""
    found = []
    scopes = [tree] + [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    exported = _exported(tree)
    for scope in scopes:
        read = _read_names(scope)
        for node in _own_nodes(scope):
            if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    name = alias.asname or alias.name.split(".")[0]
                    if alias.name != "*" and name not in read and name not in exported:
                        found.append((node.lineno, name))
    return sorted(found)


def unused_locals(tree) -> list:
    """(line, name) of each local variable of a function that is assigned and never read. As in
    pyflakes, names bound by unpacking a tuple or by a for loop are not counted, nor names that
    start with an underscore; `with ... as name` and `except ... as name` are."""
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        read = _read_names(function)
        declared = set()
        bound = []
        for node in _own_nodes(function):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                declared.update(node.names)
            elif isinstance(node, ast.Assign):
                bound += [(t.lineno, t.id) for t in node.targets if isinstance(t, ast.Name)]
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(node.target, ast.Name):
                if not isinstance(node, ast.AnnAssign) or node.value is not None:
                    bound.append((node.target.lineno, node.target.id))
            elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                bound.append((node.optional_vars.lineno, node.optional_vars.id))
            elif isinstance(node, ast.ExceptHandler) and node.name:
                bound.append((node.lineno, node.name))
        found += [(line, name) for line, name in bound
                  if name not in read and name not in declared and not name.startswith("_")]
    return sorted(set(found))


def print_calls(tree) -> list:
    """Lines that call print()."""
    return sorted(node.lineno for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print")


def long_lines(text) -> list:
    return [number for number, line in enumerate(text.splitlines(), 1) if len(line) > MAX_LINE]


def tab_indented(text) -> list:
    """Lines whose indentation holds a tab. Only the tokens' own indentation counts, so a tab
    inside a string (a unit file, for example) is not one."""
    lines = set()
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.INDENT and "\t" in token.string:
            lines.add(token.start[0])
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip(" ")
        if stripped.startswith("\t") and number not in lines and _code_line(text, number):
            lines.add(number)
    return sorted(lines)


def _code_line(text, number) -> bool:
    """Whether line `number` starts outside a string literal."""
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.STRING and token.start[0] < number <= token.end[0]:
            return False
    return True


class PackageSourceTest(support.TestCase):

    def test_every_module_is_checked(self):
        names = [name for name, _ in modules()]
        self.check("the package's modules are found", "__init__.py" in names and "webui.py" in names, names)

    def test_imports_are_used(self):
        for name, text in modules():
            found = unused_imports(ast.parse(text))
            self.check(f"{name}: every import is used", not found, found)

    def test_local_variables_are_read(self):
        for name, text in modules():
            found = unused_locals(ast.parse(text))
            self.check(f"{name}: every local variable that is assigned is read", not found, found)

    def test_only_the_command_line_and_the_wizard_print(self):
        for name, text in modules():
            if name not in PRINTING:
                found = print_calls(ast.parse(text))
                self.check(f"{name}: no print()", not found, found)

    def test_lines_and_indentation(self):
        for name, text in modules():
            self.check(f"{name}: no line over {MAX_LINE} characters", not long_lines(text), long_lines(text))
            self.check(f"{name}: no tab in the indentation", not tab_indented(text), tab_indented(text))

    def test_every_module_has_a_docstring(self):
        for name, text in modules():
            self.check(f"{name}: has a module docstring", bool(ast.get_docstring(ast.parse(text))))


class CheckerTest(support.TestCase):
    """The checks themselves, on small sources with and without what they look for."""

    def test_unused_import(self):
        tree = ast.parse("import os\nimport sys as system\nfrom . import a, b\n"
                         "def f():\n    import json\n    return os.sep + a\n")
        self.check("unused imports are found, in their scope",
                   unused_imports(tree) == [(2, "system"), (3, "b"), (5, "json")], unused_imports(tree))
        self.check("an import used only by a nested function counts as used",
                   unused_imports(ast.parse("import os\ndef f():\n    return lambda: os.sep\n")) == [])
        self.check("__future__ and names in __all__ are not reported",
                   unused_imports(ast.parse("from __future__ import annotations\nfrom .x import y\n"
                                            "__all__ = ['y']\n")) == [])

    def test_unused_local(self):
        source = ("def f(items):\n    total = 0\n    left = 1\n    first, second = items\n"
                  "    for item in items:\n        total += item\n    with open('x') as handle:\n        pass\n"
                  "    try:\n        pass\n    except OSError as e:\n        pass\n"
                  "    _ignored = 2\n    def g():\n        return left\n    return g\n")
        self.check("assigned names that nothing reads are found",
                   unused_locals(ast.parse(source)) == [(7, "handle"), (11, "e")], unused_locals(ast.parse(source)))
        self.check("a name a nested function reads, a tuple target and a loop variable are not reported",
                   unused_locals(ast.parse("def f():\n    a = 1\n    return [a for _ in ()]\n")) == [])

    def test_print_and_lines(self):
        self.check("print calls are found", print_calls(ast.parse("x = print\nprint('a')\n")) == [2])
        self.check("long lines are found", long_lines("a\n" + "b" * 121 + "\n") == [2])
        self.check("tab indentation is found, a tab inside a string is not",
                   tab_indented("if x:\n\ty = 1\n") == [2] and tab_indented('x = """\n\tunit\n"""\n') == [])
