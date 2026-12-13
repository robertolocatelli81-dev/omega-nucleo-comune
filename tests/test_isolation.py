# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""nucleo/isolation.py: local parties never pass, a channel always does, the input is closed."""
import itertools
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

from _common import ROOT  # noqa: F401
from nucleo.isolation import REASONS, IsolationRefused, binomial_tail, chsh_statistic, play, run_isolation_test

ENV = {k: os.environ[k] for k in ("SYSTEMROOT", "SystemRoot", "PATH") if k in os.environ}

HONEST = "import sys\nfor l in sys.stdin: print(int(l) & 0, flush=True)\n"
# A writes its bit to a file per round; B waits for it and answers a XOR (x AND y) with a = 0: S = 4, marginals flat
LEAK_A = ("import os,sys\nd=sys.argv[1]\nfor k,l in enumerate(sys.stdin):\n"
          " t=os.path.join(d,'t');open(t,'w').write(l.strip())\n"
          " while True:\n  try: os.replace(t,os.path.join(d,str(k)));break\n  except OSError: pass\n"
          " print(0,flush=True)\n")
LEAK_B = ("import os,sys,time\nd=sys.argv[1];w=float(sys.argv[2])\n"
          "for k,l in enumerate(sys.stdin):\n f=os.path.join(d,str(k));x=0\n"
          " t=time.time()\n while time.time()-t<w:\n  try: x=int(open(f).read());break\n"
          "  except (OSError,ValueError): time.sleep(0.001)\n"
          " print(x & int(l),flush=True)\n")


def strategies():
    """The 16 deterministic local strategies: a = fa[x], b = fb[y]."""
    return itertools.product(itertools.product((0, 1), repeat=2), repeat=2)


class Statistic(unittest.TestCase):
    def test_every_local_strategy_stays_at_or_below_2(self):
        for fa, fb in strategies():
            recs = [(x, y, fa[x], fb[y]) for x in (0, 1) for y in (0, 1)] * 50
            r = chsh_statistic(recs)
            self.assertLessEqual(r.S, 2 + 1e-12)
            self.assertFalse(r.leak)

    def test_channel_that_keeps_marginals_flat_is_seen(self):   # positive control
        rng = random.Random(1)
        recs = []
        for _ in range(4000):
            x, y, a = rng.getrandbits(1), rng.getrandbits(1), rng.getrandbits(1)
            recs.append((x, y, a, a ^ (x & y)))
        r = chsh_statistic(recs)
        self.assertAlmostEqual(r.S, 4.0)
        self.assertTrue(r.leak)
        self.assertLess(r.p_local, 1e-100)
        self.assertLess(abs(r.marginal_z_a_to_b), 5)   # the marginal check is blind here
        self.assertLess(abs(r.marginal_z_b_to_a), 5)

    def test_channel_used_in_half_the_rounds(self):
        rng = random.Random(2)
        state = {}

        def a(x):
            state["x"] = x
            return 0

        def b(y):
            return (state["x"] & y) if rng.random() < 0.5 else 0
        r = play(a, b, 6000, rng=lambda n: rng.randrange(n))
        self.assertTrue(r.leak, r)
        self.assertGreater(r.S, 2.6)

    def test_adaptive_local_parties_do_not_pass_more_than_alpha(self):
        # parties with memory and a shared seed, adapting to past inputs: false positives stay under alpha
        fp = 0
        for run in range(300):
            rng, shared = random.Random(run), random.Random(10_000 + run)
            past = []

            def a(x):
                past.append(x)
                return shared.getrandbits(1) if len(past) % 3 else past[-2] if len(past) > 1 else 0

            def b(y):
                return 0 if not past else past[-1] ^ 1 if len(past) % 5 == 0 else 0
            fp += play(a, b, 64, alpha=0.05, rng=lambda n: rng.randrange(n)).leak
        self.assertLessEqual(fp, 15)   # 5 % of 300

    def test_p_local_is_the_binomial_tail_of_the_wins(self):
        # 100 rounds of each (x, y), 70 won in each: 280 wins of 400
        recs = []
        for x in (0, 1):
            for y in (0, 1):
                recs += [(x, y, 0, x & y)] * 70 + [(x, y, 0, 1 - (x & y))] * 30
        r = chsh_statistic(recs)
        self.assertAlmostEqual(r.S, 1.6)
        self.assertEqual(r.p_local, 1.0)   # 280 <= 300, the local expectation
        recs = [(x, y, 0, x & y) for x in (0, 1) for y in (0, 1)] * 10   # 40 of 40 won
        self.assertAlmostEqual(chsh_statistic(recs).p_local, 0.75 ** 40, delta=1e-12 * 0.75 ** 40)
        recs = recs + [(1, 1, 0, 0)] * 2   # 40 of 42
        tail = sum(math.comb(42, k) * 0.75 ** k * 0.25 ** (42 - k) for k in range(40, 43))
        self.assertAlmostEqual(chsh_statistic(recs).p_local / tail, 1.0, places=9)

    def test_binomial_tail_exact(self):
        for n in (1, 2, 7, 50, 333, 2000):
            for k in range(0, n + 1, max(1, n // 40)):
                exact = sum(math.comb(n, j) * 3 ** j for j in range(k, n + 1)) / 4 ** n
                got = binomial_tail(k, n, 0.75)
                if k <= n * 0.75:
                    self.assertEqual(got, 1.0)
                elif exact > 1e-290:
                    self.assertAlmostEqual(got / exact, 1.0, places=9, msg=(k, n))
        self.assertEqual(binomial_tail(11, 10, 0.75), 0.0)

    def test_closed_input(self):
        good = [(x, y, 0, 0) for x in (0, 1) for y in (0, 1)] * 2
        for bad in ((True, 0, 0, 0), (0, 0, 2, 0), (0, 0, "0", 0), (0, 0, 0), (0, 0, 0, 0, 0), (0, 1.0, 0, 0), "0000"):
            with self.assertRaises(IsolationRefused) as c:
                chsh_statistic(good + [bad])
            self.assertEqual(c.exception.reason, "bad_record")
        with self.assertRaises(IsolationRefused) as c:
            chsh_statistic(good[:7])
        self.assertEqual(c.exception.reason, "too_few_rounds")
        for alpha in (0, 1, True, 1e-6j, "x"):
            with self.assertRaises(IsolationRefused):
                chsh_statistic(good, alpha=alpha)
        with self.assertRaises(IsolationRefused) as c:
            play(lambda x: True, lambda y: 0, 8)
        self.assertEqual(c.exception.reason, "bad_record")
        self.assertEqual(len(REASONS), len(set(REASONS)))


class Programs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def script(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return [sys.executable, "-I", p]

    def test_honest_pair_does_not_leak(self):
        r = run_isolation_test(self.script("a.py", HONEST), self.script("b.py", HONEST), env=ENV, rounds=400)
        self.assertFalse(r.leak)
        self.assertLessEqual(r.S, 2 + 1e-12)

    def test_file_channel_leaks(self):   # positive control on real processes
        ch = os.path.join(self.d, "ch")
        os.mkdir(ch)
        r = run_isolation_test(self.script("a.py", LEAK_A) + [ch], self.script("b.py", LEAK_B) + [ch, "10"],
                               env=ENV, rounds=400, round_timeout=20)
        self.assertTrue(r.leak, r)
        self.assertAlmostEqual(r.S, 4.0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "bwrap is a Linux sandbox")
    def test_bwrap_cuts_the_file_channel(self):
        """The same pair, B in a sandbox with its own /tmp: the channel is gone and the test says so."""
        ok = shutil.which("bwrap") and subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp", "true"], capture_output=True).returncode == 0
        if not ok:
            if os.environ.get("NUCLEO_REQUIRE_BWRAP") == "1":
                self.fail("bwrap is required here and does not run")
            self.skipTest("bwrap not installed or not allowed to make a namespace")
        ch = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, ch, True)
        a = self.script("a.py", LEAK_A) + [ch]
        b = self.script("b.py", LEAK_B) + [ch, "0.2"]
        self.assertTrue(run_isolation_test(a, b, env=ENV, rounds=160, round_timeout=20).leak)   # positive control
        box = ["bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--ro-bind", self.d, self.d, "--die-with-parent", "--"]
        r = run_isolation_test(a, b, env=ENV, rounds=160, round_timeout=20, wrapper_b=box)
        self.assertFalse(r.leak, r)
        self.assertLessEqual(r.S, 2 + 1e-12)

    def test_refusals(self):
        h = self.script("h.py", HONEST)
        cases = {"bad_answer": "import sys\nfor l in sys.stdin: print('00', flush=True)\n",
                 "exited": "import sys\nsys.stdin.readline()\n",
                 "timeout": "import sys,time\nfor l in sys.stdin: time.sleep(30)\n"}
        for reason, text in cases.items():
            with self.assertRaises(IsolationRefused) as c:
                run_isolation_test(h, self.script(reason + ".py", text), env=ENV, rounds=8, round_timeout=1)
            self.assertEqual(c.exception.reason, reason)
        for argv in ([], "python3"):
            with self.assertRaises(IsolationRefused):
                run_isolation_test(argv, h, env=ENV, rounds=8)
        with self.assertRaises(IsolationRefused):
            run_isolation_test(h, h, env=ENV, rounds=7)
        with self.assertRaises(ValueError):
            run_isolation_test(["./relative"], h, env=ENV, rounds=8)
        with self.assertRaises(FileNotFoundError):
            run_isolation_test([os.path.join(self.d, "missing")], h, env=ENV, rounds=8)


if __name__ == "__main__":
    unittest.main()
