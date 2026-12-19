# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""tools/check_programs.py: a program by its name is found in every form ruff S607 misses, and an absolute one is not."""
import importlib.util
import itertools
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("check_programs", os.path.join(ROOT, "tools", "check_programs.py"))
C = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(C)
except SystemExit:
    raise ImportError("tools/check_programs.py runs its main when imported") from None


def found(text):
    return [line.split(":")[1] for line in C.check("m.py", text)]


class CheckPrograms(unittest.TestCase):
    def test_every_call_form_and_name(self):
        n = 0
        for prog, call, form in itertools.product(("openssl", "icacls", "git", "podman"),
                                                  ("subprocess.run({a})", "subprocess.Popen({a})",
                                                   "subprocess.check_output({a})"),
                                                  ("[{p!r}, '-v']", "({p!r},)", "[PROG]", "args=[{p!r}]")):
            text = "import subprocess\nPROG = %r\n\n\ndef f():\n    %s\n" % (prog, call.format(a=form.format(p=prog)))
            self.assertEqual(found(text), ["6"], text)
            whole = text.replace("%r" % prog, "%r" % ("/usr/bin/" + prog))
            self.assertEqual(found(whole), [], whole)
            n += 1
        self.assertEqual(n, 48)

    def test_command_string_and_which(self):
        self.assertEqual(found("import os\n\n\ndef f():\n    os.system('tar -xf a')\n"), ["5"])
        self.assertEqual(found("import os\n\n\ndef f():\n    os.system('/bin/tar -xf a')\n"), [])
        self.assertEqual(found("import shutil\n\n\ndef f(n):\n    return shutil.which(n)\n"), ["5"])
        checked = ("import os, shutil\n\n\ndef f(n):\n    e = shutil.which(n)\n"
                   "    return e if e and os.path.isabs(e) else None\n")
        self.assertEqual(found(checked), [])
        not_a_name = ("import subprocess, sys\n\n\ndef f(x):\n    subprocess.run([sys.executable, x])\n"
                      "    subprocess.run([x])\n")
        self.assertEqual(found(not_a_name), [])
        excepted = "import subprocess\n\n\ndef f():\n    subprocess.run(['git'])   # program-ok: a test helper\n"
        self.assertEqual(found(excepted), [])
        self.assertEqual(found("class A:\n    def f(self, loop):\n        loop.run(['git'])\n"), [])

    def test_the_names_an_import_gives(self):
        # ruff S607 does not see these either: a constant through an alias or a name taken from the module
        for head, call in (("import subprocess as sp", "sp.run([PROG])"), ("from subprocess import run", "run([PROG])"),
                           ("from subprocess import Popen as P", "P([PROG])"), ("import os as o", "o.system(PROG)"),
                           ("from os import execvp", "execvp(PROG, [PROG])"),
                           ("import os", "os.posix_" + "spawnp(PROG, [], {})"),
                           ("import os", "os.system(f'{PROG} -x')"), ("import os", "os.system(f'tar -x {PROG}')")):
            text = "%s\nPROG = 'tar'\n\n\ndef f():\n    %s\n" % (head, call)
            self.assertEqual(found(text), [] if call.startswith("os.system(f'{") else ["6"], text)
            self.assertEqual(found(text.replace("'tar'", "'/bin/tar'").replace("f'tar", "f'/bin/tar")), [], text)
        self.assertEqual(found("import subprocess as sp\n\n\ndef f(loop):\n    loop.run(['git'])\n"), [])

    def test_the_innermost_function_and_the_lines_after_which(self):
        two = ("import subprocess\n\n\ndef g():\n    PROG = 'git'\n\n\ndef f():\n    PROG = '/usr/bin/git'\n"
               "    subprocess.run([PROG])\n")
        self.assertEqual(found(two), [])
        before = "import os, shutil\n\n\ndef f(n, y):\n    os.path.isabs(y)\n    return shutil.which(n)\n"
        self.assertEqual(found(before), ["6"])

    def test_the_core_passes_and_a_planted_file_fails(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "check_programs.py"), os.path.join(ROOT, "nucleo"),
                            os.path.join(ROOT, "nucleo_sync.py"), os.path.join(ROOT, "fonti.py")],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip().splitlines()[-1]), (0, "found: 0"), r.stdout)
        with tempfile.TemporaryDirectory() as d:
            for name, rc in (("m.py", 1), ("test_m.py", 0)):
                with open(os.path.join(d, name), "w", encoding="utf-8", newline="") as fh:
                    fh.write("import subprocess\nsubprocess.run(['openssl', 'version'])\n")
                r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "check_programs.py"), d],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, rc, r.stdout)
                os.remove(os.path.join(d, name))


if __name__ == "__main__":
    unittest.main()
