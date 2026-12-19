# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A program started by its name (CWE-426/427): what ruff S607 does not see. Exit 1 with the places, 0 otherwise.

ruff S607 finds a literal name as the first element of an argv list. This also finds the name held in a constant
(`OPENSSL = "openssl"` and then `[OPENSSL, ...]`), also through `import subprocess as sp` or `from subprocess import
run`, the first word of a command string (`os.system("tar -x")`, or an f-string that begins with it), and a
`shutil.which` whose answer is not checked to be an absolute path in the three lines after it: on Windows which() and
CreateProcess look in the current folder first. The fix is `nucleo.programs.which_absolute` or `run_program`.
Not seen: a name that an f-string begins with a {field}, a constant set by a tuple assignment, a relative path
(`./tool`). Test files (test_*.py) are not checked. An exception is a comment `program-ok: <reason>` on the line.
Usage: python tools/check_programs.py <file or folder>..."""
import ast
import pathlib
import re
import sys

SUBPROCESS = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
OS_BY_NAME = {"spawnlp", "spawnlpe", "spawnvp", "spawnvpe", "execlp", "execlpe", "execvp", "execvpe", "system", "popen",
              "posix_spawnp"}
CHECKED = re.compile(r"is_?abs(?:olute)?\(|_rooted\(")


def _strings(node):
    return {b.targets[0].id: b.value.value for b in ast.walk(node)
            if isinstance(b, ast.Assign) and len(b.targets) == 1 and isinstance(b.targets[0], ast.Name)
            and isinstance(b.value, ast.Constant) and isinstance(b.value.value, str)}


def _imports(tree):
    """`import subprocess as sp` and `from subprocess import run as r`: the names a call may use for the two modules."""
    mods, names = {}, {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods.update({a.asname or a.name: a.name for a in n.names if a.name in ("os", "subprocess")})
        elif isinstance(n, ast.ImportFrom) and n.module in ("os", "subprocess"):
            names.update({a.asname or a.name: (n.module, a.name) for a in n.names})
    return mods, names


def _name(call, imports=({}, {})):
    f = call.func
    if isinstance(f, ast.Attribute):
        mod = f.value.id if isinstance(f.value, ast.Name) else ""
        return imports[0].get(mod, mod), f.attr
    return imports[1].get(getattr(f, "id", ""), ("", getattr(f, "id", "")))


def _program(call, consts, imports):
    mod, name = _name(call, imports)
    if not ((mod == "subprocess" and name in SUBPROCESS) or (mod == "os" and name in OS_BY_NAME)):
        return None
    a = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
    if isinstance(a, ast.JoinedStr) and a.values and isinstance(a.values[0], ast.Constant):
        a = a.values[0]                  # f"tar -x {name}": the first word is written out
    if isinstance(a, ast.Constant) and isinstance(a.value, str):
        return (a.value.split() or [""])[0]
    if isinstance(a, (ast.List, ast.Tuple)):
        a = a.elts[0] if a.elts else None
    if isinstance(a, ast.Constant) and isinstance(a.value, str):
        return a.value
    if isinstance(a, ast.Name):
        return consts.get(a.id)
    return None


def check(path, text):
    tree = ast.parse(text)
    lines = text.splitlines()
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    module = _strings(tree)
    imports = _imports(tree)
    out = []
    for c in ast.walk(tree):
        if not isinstance(c, ast.Call) or "program-ok:" in lines[c.lineno - 1]:
            continue
        inner = [f for f in funcs if f.lineno <= c.lineno <= f.end_lineno]
        consts = {**module, **(_strings(min(inner, key=lambda f: f.end_lineno - f.lineno)) if inner else {})}
        prog = _program(c, consts, imports)
        if prog and not re.search(r"[/\\]", prog):
            out.append("%s:%d: program %r started by its name" % (path, c.lineno, prog))
        if _name(c, imports) == ("shutil", "which") and not CHECKED.search("\n".join(lines[c.lineno - 1:c.lineno + 3])):
            out.append("%s:%d: shutil.which answer not checked to be absolute" % (path, c.lineno))
    return out


def main(argv):
    found = []
    for a in argv[1:] or ["."]:
        p = pathlib.Path(a)
        for f in sorted([p] if p.is_file() else p.rglob("*.py")):
            if f.name.startswith("test_") or any(x in f.parts for x in (".git", "__pycache__")):
                continue
            found += check(str(f), f.read_text(encoding="utf-8"))
    print("\n".join(found + ["found: %d" % len(found)]))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
