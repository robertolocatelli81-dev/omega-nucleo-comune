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
import threading
import time
import unittest
from unittest import mock

import _common
from _common import ROOT  # noqa: F401
from nucleo import isolation
from nucleo.isolation import (REASONS, IsolationRefused, _is_batch, binomial_tail, chsh_statistic, play,
                              run_isolation_test)

ENV = {k: os.environ[k] for k in ("SYSTEMROOT", "SystemRoot", "PATH") if k in os.environ}
# seconds for a party that is stopped by the time limit after it has done its part: 2 were too few to start Python and a
# helper on a slow machine (macos-26-intel, run 52849799925), and the test failed without a defect of the code
SLOW = 8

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
        self.assertEqual(binomial_tail(0, 0, 0.75), 1.0)
        for bad in ((5, 10, float("nan")), (5, 10, 0.0), (5, 10, 1.0), (5, 10, 1.5), (5, 10, 1), (5.0, 10, 0.75),
                    (True, 10, 0.75), (8, 10.0, 0.75), (1, -5, 0.75), ("8", 10, 0.75), (5, 10, None)):
            with self.assertRaises(IsolationRefused) as c:
                binomial_tail(*bad)
            self.assertEqual(c.exception.reason, "bad_argument", bad)

    def test_closed_input(self):
        good = [(x, y, 0, 0) for x in (0, 1) for y in (0, 1)] * 2
        for bad in ((True, 0, 0, 0), (0, 0, 2, 0), (0, 0, "0", 0), (0, 0, 0), (0, 0, 0, 0, 0), (0, 1.0, 0, 0), "0000"):
            with self.assertRaises(IsolationRefused) as c:
                chsh_statistic(good + [bad])
            self.assertEqual(c.exception.reason, "bad_record")
        with self.assertRaises(IsolationRefused) as c:
            chsh_statistic(good[:7])
        self.assertEqual(c.exception.reason, "too_few_rounds")
        for alpha in (0, 1, True, 1e-6j, "x", 0.0, 1.0, float("nan"), None):
            with self.assertRaises(IsolationRefused):
                chsh_statistic(good, alpha=alpha)
        with self.assertRaises(IsolationRefused) as c:
            play(lambda x: True, lambda y: 0, 8)
        self.assertEqual(c.exception.reason, "bad_record")
        self.assertEqual(len(REASONS), len(set(REASONS)))

    def test_every_number_of_the_result(self):
        # (0,0): 3 same of 4; (0,1): 4 of 4; (1,0): 2 of 4; (1,1): 1 of 4, with b = 1 in 1, 0, 2, 3 of them
        recs = ([(0, 0, 0, 0)] * 3 + [(0, 0, 0, 1)] + [(0, 1, 0, 0)] * 4 + [(1, 0, 0, 0)] * 2 + [(1, 0, 0, 1)] * 2
                + [(1, 1, 1, 1)] + [(1, 1, 0, 1)] * 2 + [(1, 1, 1, 0)])
        r = chsh_statistic(recs, alpha=0.5)
        self.assertEqual(r.counts, ((0, 0, 4, 3, 1), (0, 1, 4, 4, 0), (1, 0, 4, 2, 2), (1, 1, 4, 1, 3)))
        self.assertEqual(r.rounds, 16)
        self.assertAlmostEqual(r.S, 0.5 + 1 + 0 + 0.5)
        se = math.sqrt((1 - 0.25) / 3 + 0 + 1 / 3 + (1 - 0.25) / 3)
        self.assertAlmostEqual(r.se, se)
        self.assertAlmostEqual(r.z, (2.0 - 2) / se)
        self.assertEqual((r.p_local, r.leak), (1.0, False))
        # P(b=1 | x): 1/8 against 5/8; P(a=1 | y): 0 against 2/8
        self.assertAlmostEqual(r.marginal_z_a_to_b, (5 / 8 - 1 / 8) / math.sqrt(6 / 16 * 10 / 16 * (1 / 8 + 1 / 8)))
        self.assertAlmostEqual(r.marginal_z_b_to_a, (2 / 8 - 0) / math.sqrt(2 / 16 * 14 / 16 * (1 / 8 + 1 / 8)))
        self.assertEqual((r.p_signal, r.signalling), (4 * math.exp(-8 ** 2 / 32), False))   # sums 8 (x, b) and 4 (y, a)
        self.assertTrue(chsh_statistic(recs, alpha=0.55).signalling)
        self.assertFalse(chsh_statistic(recs, alpha=r.p_signal).signalling)   # p_signal < alpha, not <=
        full = chsh_statistic([(x, y, 0, x & y) for x in (0, 1) for y in (0, 1)] * 10)   # S = 4, no spread
        self.assertEqual((full.se, full.z), (0.0, math.inf))
        flat = chsh_statistic([(x, y, 0, 0) for x in (0, 1) for y in (0, 1)] * 10)       # S = 2, no spread
        self.assertEqual((flat.se, flat.z, flat.marginal_z_a_to_b), (0.0, 0.0, 0.0))
        # leak is p_local < alpha, not <=
        p = full.p_local
        recs = [(x, y, 0, x & y) for x in (0, 1) for y in (0, 1)] * 10
        self.assertFalse(chsh_statistic(recs, alpha=p).leak)
        self.assertTrue(chsh_statistic(recs, alpha=p * (1 + 1e-12)).leak)
        with mock.patch("nucleo.isolation.MAX_ROUNDS", 16):
            self.assertEqual(chsh_statistic(iter(recs[:16])).rounds, 16)
            with self.assertRaises(IsolationRefused) as c:
                chsh_statistic(iter(recs[:17]))
            self.assertEqual(c.exception.reason, "bad_argument")

    def test_a_record_is_a_tuple_or_a_list(self):
        good = [(x, y, 0, 0) for x in (0, 1) for y in (0, 1)] * 2
        for bad in (bytearray(4), (v for v in (0, 0, 0, 0)), 5, None, range(4), b"\0\0\0\0"):
            with self.assertRaises(IsolationRefused) as c:
                chsh_statistic(good + [bad])
            self.assertEqual(c.exception.reason, "bad_record")
        self.assertEqual(chsh_statistic(good + [[0, 0, 0, 0]]).rounds, 9)

    def test_inputs_that_are_not_uniform_are_refused_not_judged(self):
        # constant answers (S = 2) with a biased draw: the per-round score would call it a leak
        recs = [(0, 0, 0, 0)] * 100 + [(0, 1, 0, 0)] * 100 + [(1, 0, 0, 0)] * 100 + [(1, 1, 0, 0)] * 2
        with self.assertRaises(IsolationRefused) as c:
            chsh_statistic(recs)
        self.assertEqual((c.exception.reason, c.exception.detail), ("bad_record", "x and y are not uniform"))
        rng = random.Random(7)
        with self.assertRaises(IsolationRefused) as c:
            play(lambda x: 0, lambda y: 0, 2000, rng=lambda n: int(rng.random() < 0.4))
        self.assertEqual(c.exception.detail, "x and y are not uniform")
        # the edge, exactly: 4·|count - n/4| against 4·sqrt(n·ln(8e9)/2), n = 4000 -> 213.5
        for d, refused in ((213, False), (214, True)):
            recs = ([(0, 0, 0, 0)] * (1000 + d) + [(0, 1, 0, 0)] * (1000 - d)
                    + [(1, 0, 0, 0)] * 1000 + [(1, 1, 0, 0)] * 1000)
            if refused:
                self.assertRaises(IsolationRefused, chsh_statistic, recs)
            else:
                chsh_statistic(recs)
        for run in range(300):   # a uniform draw is not refused
            rng = random.Random(run)
            play(lambda x: 0, lambda y: 0, 200 + run, rng=lambda n: rng.randrange(n))

    def test_an_answer_that_copies_the_other_bit_is_signalling(self):
        rng, st = random.Random(3), {}

        def a(x):
            st["x"] = x
            return 0
        r = play(a, lambda y: st["x"], 2000, rng=lambda n: rng.randrange(n))   # b = x: S = 2, CHSH is blind
        self.assertAlmostEqual(r.S, 2.0)
        self.assertFalse(r.leak)
        self.assertTrue(r.signalling)
        self.assertEqual(r.p_signal, 4 * math.exp(-2000 ** 2 / (2 * 2000)))
        self.assertGreater(r.marginal_z_a_to_b, 40)
        self.assertLess(abs(r.marginal_z_b_to_a), 5)
        st["y"] = 0
        r = play(lambda x: st["y"], lambda y: st.__setitem__("y", y) or 0, 2000, rng=lambda n: rng.randrange(n))
        self.assertFalse(r.signalling)   # A answered before B got y: the y it copies is the one of the round before
        st["q"] = []

        def b2(y):
            st["q"].append(y)
            return 0
        r = play(lambda x: 0, b2, 400, rng=lambda n: rng.randrange(n))
        self.assertEqual((r.p_signal, r.signalling), (1.0, False))
        recs = [(x, y, 1 - y, 0) for x in (0, 1) for y in (0, 1)] * 100    # a = NOT y, the other direction and sign
        r = chsh_statistic(recs)
        self.assertEqual(r.p_signal, 4 * math.exp(-400 ** 2 / (2 * 400)))
        self.assertTrue(r.signalling)
        self.assertLess(r.marginal_z_b_to_a, -15)
        self.assertEqual(r.marginal_z_a_to_b, 0.0)
        recs = [(x, y, 0, x) for x in (0, 1) for y in (0, 1)] * 13 + [(x, y, 0, 0) for x in (0, 1) for y in (0, 1)] * 2
        r = chsh_statistic(recs, alpha=0.05)   # tb = 2·26 = 52 on 60 rounds... p_signal = 4·exp(-52²/120)
        self.assertEqual(r.p_signal, 4 * math.exp(-52 ** 2 / 120))
        # the channel with flat marginals is not signalling, and local parties with memory stay under alpha
        rng = random.Random(1)
        recs = [(x, y, a_, a_ ^ (x & y)) for x, y, a_ in ((rng.getrandbits(1), rng.getrandbits(1), rng.getrandbits(1))
                                                         for _ in range(4000))]
        self.assertFalse(chsh_statistic(recs).signalling)
        fp = 0
        for run in range(300):
            rng, past = random.Random(run), []

            def a3(x):
                past.append(x)
                return past[-2] if len(past) > 1 else 0

            def b3(y):
                return past[-2] if len(past) > 1 else 0   # the x of the round before: memory, not a channel
            fp += play(a3, b3, 64, alpha=0.05, rng=lambda n: rng.randrange(n)).signalling
        self.assertLessEqual(fp, 15)

    def test_play_refuses_before_the_first_round(self):
        calls = []

        def a(x):
            calls.append(x)
            return 0
        for kw in ({"alpha": "x"}, {"alpha": 1}, {"rng": 0}, {"rng": "x"}):
            with self.assertRaises(IsolationRefused) as c:
                play(a, a, 64, **kw)
            self.assertEqual(c.exception.reason, "bad_argument")
        self.assertRaises(IsolationRefused, play, a, 5, 64)
        with self.assertRaises(IsolationRefused) as c:
            play(a, a, 64, rng=lambda n: True)
        self.assertEqual(c.exception.reason, "bad_record")
        self.assertEqual(calls, [])
        for rounds in (7, 10_000_001, True, 8.0, "8"):
            with self.assertRaises(IsolationRefused) as c:
                play(a, a, rounds)
            self.assertEqual(c.exception.reason, "bad_argument")
        self.assertEqual(calls, [])
        with self.assertRaises(IsolationRefused) as c:   # a bad answer of A ends the round there: B is not asked
            play(lambda x: 2, a, 8)
        self.assertEqual((c.exception.detail, calls), ("answer of A", []))
        seen, bits = [], itertools.cycle((0, 0, 0, 1, 1, 0, 1, 1))

        def rng(n):
            seen.append(n)
            return next(bits)
        r = play(a, a, 400, rng=rng)
        self.assertEqual(seen, [2] * 800)   # the tester's bits come from rng when one is given
        self.assertEqual([c[2] for c in r.counts], [100] * 4)

    def test_batch_file_names(self):
        for name, yes in (("C:\\x\\a.bat", True), ("C:\\x\\a.CMD", True), ("C:\\x\\a.bat.", True), ("C:\\x\\a.cmd . ", True),
                          ("C:\\x\\a.exe", False), ("C:\\x\\bat", False), ("C:\\x\\a.bat.exe", False)):
            self.assertEqual(_is_batch(name), yes, name)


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
        r = run_isolation_test(self.script("a.py", HONEST), self.script("b.py", HONEST), env=ENV, rounds=400,
                               round_timeout=20)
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
            ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--tmpfs", "/tmp", "true"],
            capture_output=True).returncode == 0
        if not ok:
            if os.environ.get("NUCLEO_REQUIRE_BWRAP") == "1":
                self.fail("bwrap is required here and does not run")
            self.skipTest("bwrap not installed or not allowed to make a namespace")
        ch = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, ch, True)
        a = self.script("a.py", LEAK_A) + [ch]
        b = self.script("b.py", LEAK_B) + [ch, "0.2"]
        self.assertTrue(run_isolation_test(a, b, env=ENV, rounds=160, round_timeout=20).leak)   # positive control
        box = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", self.d, self.d,
               "--die-with-parent", "--"]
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
                run_isolation_test(h, self.script(reason + ".py", text), env=ENV, rounds=8,
                                   round_timeout=1 if reason == "timeout" else 20)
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
        with self.assertRaises(FileNotFoundError):
            run_isolation_test([self.d], h, env=ENV, rounds=8)   # a folder is not a program
        with self.assertRaises(ValueError):
            run_isolation_test(h, h, env=ENV, rounds=8, wrapper_b=["./relative"])
        with self.assertRaises(FileNotFoundError):
            run_isolation_test(h, h, env=ENV, rounds=8, wrapper_a=["nucleo-no-such-program"])
        for kw in ({"round_timeout": 0}, {"round_timeout": 3601}, {"round_timeout": True}, {"round_timeout": "1"},
                   {"rounds": 10_000_001}, {"rounds": True}):
            with self.assertRaises(IsolationRefused) as c:
                run_isolation_test(h, h, env=ENV, **dict({"rounds": 8}, **kw))
            self.assertEqual(c.exception.reason, "bad_argument")
        # a line without end: refused at its first 8 bytes, not read to the end
        text = ("import sys,time\nsys.stdin.readline()\nwhile True: sys.stdout.buffer.write(b'0'*4096); "
                "sys.stdout.buffer.flush(); time.sleep(0.01)\n")
        with self.assertRaises(IsolationRefused) as c:
            run_isolation_test(h, self.script("endless.py", text), env=ENV, rounds=8, round_timeout=20)
        self.assertEqual(c.exception.reason, "bad_answer")
        self.assertEqual(str(c.exception), "bad_answer: B")

    @unittest.skipUnless(os.name == "nt", "a batch file is run through cmd.exe on Windows alone")
    def test_batch_file_is_refused_on_windows(self):
        bat = os.path.join(self.d, "a.bat")
        with open(bat, "w") as f:
            f.write("@echo 0\n")
        with self.assertRaises(ValueError):
            run_isolation_test([bat], self.script("h.py", HONEST), env=ENV, rounds=8)

    def started(self):
        return sorted(f for f in os.listdir(self.d) if f.startswith("pid_"))

    def marked(self, name, body):
        """A party that leaves a file named after its pid when it starts."""
        return self.script(name + ".py",
                           "import os,sys,time\nopen(os.path.join(%r,'pid_%s_'+str(os.getpid())),'w').close()\n"
                           % (self.d, name) + body)

    def test_one_answer_per_round(self):
        h = self.script("h.py", HONEST)
        seen = os.path.join(self.d, "bits")
        cases = {"two": "f = open(%r, 'a')\nfor l in sys.stdin: f.write(l); f.flush(); sys.stdout.write('0\\n0\\n'); "
                        "sys.stdout.flush()\n" % seen,
                 "before": "sys.stdout.write('0\\n' * 100); sys.stdout.flush()\nfor l in sys.stdin: pass\n",
                 "after": "for k, l in enumerate(sys.stdin):\n print(0, flush=True)\n if k == 39: print(0, flush=True)\n",
                 "late": "import time\nfor k, l in enumerate(sys.stdin):\n print(0, flush=True)\n"
                         " if k == 39: time.sleep(0.5); print(0, flush=True)\n"}
        threads = set(threading.enumerate())
        for name, body in cases.items():
            bad = self.script(name + ".py", "import sys\n" + body)
            for pair in ((h, bad), (bad, h)):
                with self.assertRaises(IsolationRefused) as c:
                    run_isolation_test(*pair, env=ENV, rounds=40, round_timeout=20)
                self.assertEqual(str(c.exception), "bad_answer: " + ("B" if pair[0] is h else "A"), name)
            if name == "two":   # refused at the round after the second line, not after the last round
                with open(seen) as f:
                    self.assertLessEqual(len(f.read()), 2 * 2 * 3)
        end = time.time() + 5   # every reader has ended, also the one that held lines nobody took
        while set(threading.enumerate()) - threads and time.time() < end:
            time.sleep(0.05)
        self.assertEqual(set(threading.enumerate()) - threads, set())   # those started here: one of an earlier test may end
        crlf = self.script("crlf.py", "import sys\nfor l in sys.stdin: sys.stdout.buffer.write(b'1\\r\\n'); "
                           "sys.stdout.buffer.flush()\n")
        r = run_isolation_test(h, crlf, env=ENV, rounds=200, round_timeout=20)
        self.assertEqual(r.counts[0][3], 0)   # a = 0, b = 1 read from "1\r\n": never the same
        for bad in (b"0 \n", b"1\r\r\n", b"\xef\xbb\xbf0\n", b"\n", b"00000000000\n", b"0"):
            text = ("import sys\nfor l in sys.stdin: sys.stdout.buffer.write(%r); sys.stdout.buffer.flush(); sys.exit()\n"
                    % (bad,))
            with self.assertRaises(IsolationRefused) as c:
                run_isolation_test(h, self.script("bad.py", text), env=ENV, rounds=8, round_timeout=20)
            self.assertEqual(c.exception.reason, "bad_answer", bad)

    def test_refused_before_a_program_starts_and_without_its_arguments(self):
        secret = "S3CR3T-" + "zq9"
        a = self.marked("A", HONEST) + [secret]
        env = dict(ENV, TOKEN=secret)
        for kw in ({"alpha": "x"}, {"alpha": 1}, {"round_timeout": 3601}, {"round_timeout": True}, {"rounds": True},
                   {"rounds": 10_000_001}, {"wrapper_b": "w"}, {"argv_b": "python3"}, {"argv_b": []},
                   {"wrapper_a": None}, {"env": None}, {"env": [("PATH", "x")]},
                   {"env": dict(env, N=1)}, {"argv_b": a + [5]}, {"argv_b": (v for v in a)},
                   *(() if os.name == "nt" else   # Windows encodes every str (UTF-16) and the program runs, as run_program
                     ({"argv_b": a + [secret + "\ud800"]}, {"env": dict(env, X=secret + "\ud800")})),
                   {"wrapper_b": ["env", 5]}):
            args = dict({"argv_a": a, "argv_b": a, "env": env, "rounds": 8}, **kw)
            with self.assertRaises(IsolationRefused) as c:
                run_isolation_test(args.pop("argv_a"), args.pop("argv_b"), **args)
            self.assertEqual(c.exception.reason, "bad_argument", kw)
            self.assertNotIn(secret, repr(c.exception) + str(c.exception) + repr(c.exception.args))
        self.assertEqual(self.started(), [])
        a = self.marked("deaf", "while True: time.sleep(1)\n") + [secret]   # only close() stops this one
        # B does not start: A, which only close() stops, is stopped and reaped
        made, real = [], subprocess.Popen

        def spy(*args, **kw):
            made.append(real(*args, **kw))
            return made[-1]
        for argv_b in (a[:2] + [os.path.join(self.d, "no.py"), secret], ["nucleo-no-such-program", secret]):
            with mock.patch("subprocess.Popen", spy), self.assertRaises((IsolationRefused, FileNotFoundError)) as c:
                run_isolation_test(a, argv_b, env=env, rounds=8, round_timeout=1, wrapper_a=["env", "X=" + secret])
            e = c.exception
            self.assertNotIn(secret, repr(e) + str(e) + repr(e.args) + repr(e.__context__))
        self.assertEqual([type(p.returncode) for p in made], [int, int, int], made)   # A, B, A: B's argv[0] exists once
        self.assertEqual([p.stdout.closed for p in made], [True, True, True])
        # the reader cannot start: the program just started is stopped and reaped
        del made[:]
        no_thread = mock.patch("threading.Thread.start", side_effect=RuntimeError("no thread"))
        with mock.patch("subprocess.Popen", spy), no_thread:
            self.assertRaises(RuntimeError, run_isolation_test, a, a, env=env, rounds=8)
        self.assertEqual([type(p.returncode) for p in made], [int])
        for p in made:
            p.stdout.close()
            p.stdin.close()

    def runs(self, pid):
        if os.name == "nt":   # os.kill(pid, 0) would END the process there: ask tasklist
            def listed(n):
                out = subprocess.run([os.path.join(_common.SYSDIR, "tasklist.exe"), "/FI", "PID eq %d" % n, "/NH",
                                      "/FO", "CSV"], capture_output=True).stdout.decode("utf-8", "replace")
                self.tasklist_said = out.strip()   # shown by assert_gone: its image name tells a PID reused
                return '"%d"' % n in out
            self.assertTrue(listed(os.getpid()), "tasklist does not list this very process: it would list no other")
            return listed(pid)
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        if os.path.exists("/proc/%d/stat" % pid):
            try:
                with open("/proc/%d/stat" % pid) as fh:
                    state = fh.read().rsplit(")", 1)[1].split()[0]
            except OSError:   # gone between two of these lines: read() of a reaped process is ESRCH
                return False
            if state in ("Z", "X"):   # ended, not yet reaped by init
                return False
        return True

    @unittest.skipUnless(os.path.exists("/proc/self/stat"), "the branch of runs() that reads /proc: where there is one")
    def test_a_process_that_goes_while_runs_reads_it_does_not_run(self):
        """The process is there for kill(pid, 0) and gone at read(): ESRCH (seen once in 3 suites run side by side)."""
        class Stat:
            def __init__(self, text):
                self.text = text

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                if self.text is None:
                    raise ProcessLookupError(3, "No such process")
                return self.text
        self.assertTrue(self.runs(os.getpid()))
        for text, runs in ((None, False), ("7 (a b) c) Z 1 7", False), ("7 (x) X 1 7", False), ("7 (Z) S 1 7", True)):
            with mock.patch("builtins.open", lambda *a, **k: Stat(text)):
                self.assertEqual(self.runs(os.getpid()), runs, text)
        with mock.patch("builtins.open", side_effect=FileNotFoundError(2, "gone before open")):
            self.assertFalse(self.runs(os.getpid()))

    def assert_gone(self):
        self.assertTrue(self.runs(os.getpid()))
        for f in self.started():
            # Windows: TerminateProcess and a job's end return before the process has gone; POSIX: one look, as before
            end = time.time() + (10 if os.name == "nt" else 0)
            while self.runs(int(f.rsplit("_", 1)[1])):
                if time.time() > end:
                    self.fail(f + " still runs " + getattr(self, "tasklist_said", ""))
                time.sleep(0.2)

    HELPER = ("import subprocess\nc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n"
              "open(os.path.join(%r, 'pid_helper_' + str(c.pid)), 'w').close()\n")

    def test_without_the_group_or_the_job_the_helper_of_a_party_outlives_it(self):
        """The control of the test below: with the group (POSIX) or the job (Windows) taken away, the helper is found
        running after the return. So that test sees a helper that is not stopped, on each system."""
        h, threads = self.script("h.py", HONEST), set(threading.enumerate())
        off = mock.patch("os.killpg") if os.name != "nt" else mock.patch.object(isolation, "_Job", return_value=None)
        with off as m, self.assertRaises(IsolationRefused) as c:
            run_isolation_test(h, self.marked("exits", self.HELPER % self.d + "sys.stdin.readline()\n"), env=ENV,
                               rounds=100, round_timeout=SLOW)
        self.assertEqual(c.exception.reason, "timeout")
        self.assertTrue(m.called)
        (helper,) = [int(f.rsplit("_", 1)[1]) for f in self.started() if f.startswith("pid_helper_")]
        try:
            self.assertTrue(self.runs(helper))
        finally:
            if os.name == "nt":
                subprocess.run([os.path.join(_common.SYSDIR, "taskkill.exe"), "/F", "/PID", str(helper)],
                               capture_output=True)
            else:
                os.kill(helper, 9)
        end = time.time() + 10
        while self.runs(helper) and time.time() < end:
            time.sleep(0.05)
        self.assertFalse(self.runs(helper))
        while set(threading.enumerate()) - threads and time.time() < end:   # the reader ends with the helper's pipe
            time.sleep(0.05)
        self.assertEqual(set(threading.enumerate()) - threads, set())   # those started here: one of an earlier test may end

    def test_the_job_object_of_windows_call_by_call(self):
        """kernel32 replaced by a record of the calls, on every system: the job is ended and its handle closed once; a
        party that cannot enter it is an error while it runs and none once it has ended."""
        import ctypes
        calls, answers = [], {"CreateJobObjectW": 77, "AssignProcessToJobObject": 1}

        class K:
            def __getattr__(self, name):
                def f(*a):
                    calls.append((name, *a))
                    return answers.get(name, 1)
                f.__name__ = name
                self.__dict__[name] = f
                return f

        class P:
            _handle, code = 5, None

            def poll(self):
                return self.code
        with mock.patch.object(ctypes, "WinDLL", lambda *a, **kw: K(), create=True), \
                mock.patch.object(ctypes, "get_last_error", lambda: 5, create=True):
            j = isolation._Job()
            j.take(P())
            self.assertEqual(calls, [("CreateJobObjectW", None, None), ("AssignProcessToJobObject", 77, 5)])
            del calls[:]
            j.close()
            j.close()
            self.assertEqual(calls, [("TerminateJobObject", 77, 1), ("CloseHandle", 77)])
            answers["AssignProcessToJobObject"] = 0
            j, p = isolation._Job(), P()
            with self.assertRaises(OSError) as c:
                j.take(p)
            self.assertEqual((c.exception.errno, "AssignProcessToJobObject" in str(c.exception)), (5, True))
            p.code = 0   # ended before it could enter: nothing to hold, no error
            j.take(p)
            del calls[:]
            j.close()
            self.assertEqual(calls, [("TerminateJobObject", 77, 1), ("CloseHandle", 77)])
            answers["CreateJobObjectW"] = 0
            with self.assertRaises(OSError) as c:
                isolation._Job()
            self.assertEqual((c.exception.errno, str(c.exception)), (5, "[Errno 5] CreateJobObjectW failed"))

    @unittest.skipUnless(os.name == "nt", "job objects are Windows'")
    def test_a_party_that_ended_before_the_job_is_no_error(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        j = isolation._Job()
        try:
            j.take(p)
        finally:
            j.close()

    def test_children_of_a_party_are_stopped_and_do_not_block(self):   # POSIX: process group; Windows: job object
        h = self.script("h.py", HONEST)
        helper = self.HELPER % self.d
        # the party ends and its helper holds the pipe (no end of file: a timeout); one that never reads the end of
        # input; an honest one, whose helper outlives the test
        with self.assertRaises(IsolationRefused) as c:   # A is the one that never ends: both are stopped
            run_isolation_test(self.marked("deafA", "while True: time.sleep(1)\n"), self.marked("hB", HONEST),
                               env=ENV, rounds=8,
                               round_timeout=SLOW)
        self.assertEqual(str(c.exception), "timeout: A")
        self.assertEqual(len(self.started()), 2)
        self.assert_gone()
        cases = {"exits": (helper + "sys.stdin.readline()\n", "timeout"),
                 "silent": (helper + "print(0, flush=True)\nwhile True: time.sleep(1)\n", "timeout"),
                 "honest": (helper + HONEST.split("\n", 1)[1], "result")}
        for name, (body, expected) in cases.items():
            t = time.time()
            try:
                run_isolation_test(h, self.marked(name, body), env=ENV, rounds=100, round_timeout=SLOW)
                r = "result"
            except IsolationRefused as e:
                r = e.reason
            self.assertLess(time.time() - t, 30, name)
            self.assertEqual(r, expected, name)
        self.assertEqual(len(self.started()), 8)
        time.sleep(0.2)
        self.assert_gone()
        if os.name == "nt":   # a child cannot leave the job (no breakaway limit): nothing more to test there
            return
        # a helper that left the group still holds the pipe: it is not stopped (README), and nobody waits for it
        away = ("import subprocess\nc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(25)'], "
                "start_new_session=True)\n"
                "open(os.path.join(%r, 'away_' + str(c.pid)), 'w').close()\n" % self.d + HONEST.split("\n", 1)[1])
        t = time.time()
        self.assertEqual(run_isolation_test(h, self.script("away.py", "import os,sys\n" + away), env=ENV, rounds=100,
                                            round_timeout=20).S, 2)
        self.assertLess(time.time() - t, 15)
        for f in os.listdir(self.d):
            if f.startswith("away_"):
                os.kill(int(f[5:]), 9)

    def test_the_bits_are_not_the_round_number_and_both_have_theirs_before_an_answer_is_read(self):
        # parties that bet on a bit that follows the round number: with bits from `secrets` they stay local
        count = "import sys\nfor k, l in enumerate(sys.stdin): print(%s, flush=True)\n"
        h = self.script("h.py", HONEST)
        bet = self.script("bet.py", count % "(k % 2) & int(l)")
        for a, b in ((h, bet), (bet, h)):
            r = run_isolation_test(a, b, env=ENV, rounds=400, round_timeout=20)
            self.assertFalse(r.leak, r)
        k = [0, 0]

        def by_round(i):
            def ask(bit):
                k[i] += 1
                return (k[i] % 2) & bit
            return ask
        self.assertFalse(play(lambda x: 0, by_round(0), 400).leak)
        self.assertFalse(play(by_round(1), lambda y: 0, 400).leak)
        # A answers only once B has had its bit of the round (B leaves a file per round)
        d = os.path.join(self.d, "seen")
        os.mkdir(d)
        b = self.script("b.py", "import os,sys\nfor k, l in enumerate(sys.stdin):\n"
                        " open(os.path.join(%r, str(k)), 'w').close()\n"
                        " print(0, flush=True)\n" % d)
        a = self.script("a.py", "import os,sys,time\nfor k, l in enumerate(sys.stdin):\n"
                        " while not os.path.exists(os.path.join(%r, str(k))):"
                        " time.sleep(0.001)\n print(0, flush=True)\n" % d)
        self.assertEqual(run_isolation_test(a, b, env=ENV, rounds=100, round_timeout=20).rounds, 100)

    def test_a_party_that_writes_without_end_does_not_fill_the_memory(self):
        # A floods valid answers while the tester waits for B: what waits to be read is 2 lines, not all of them
        flood = self.script("flood.py", "import sys\nwhile True: sys.stdout.buffer.write(b'0\\n' * 4096)\n")
        slow = self.script("slow.py", "import sys, time\nfor l in sys.stdin:\n time.sleep(3); print(0, flush=True)\n")
        # the peak is tracemalloc's (what Python holds, on every system), not /proc's
        code = ("import sys, tracemalloc\nsys.path.insert(0, %r)\n"
                "from nucleo.isolation import run_isolation_test, IsolationRefused\ntracemalloc.start()\n"
                "try: run_isolation_test(%r, %r, env=%r, rounds=8, round_timeout=10)\n"
                "except IsolationRefused as e: print(e)\n"
                "print(tracemalloc.get_traced_memory()[1] // 1024)\n"
                % (ROOT, flood, slow, ENV))
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, env=ENV)
        out = out.stdout.split("\n")
        self.assertEqual(out[0], "bad_answer: A")   # seen at the second round: a line nobody asked for
        self.assertLess(int(out[1]), 4_000, out)   # kB; without the limit of 2 lines, more than 30 000 in these 3 seconds

    def test_a_party_that_closed_its_input_has_exited(self):
        # it reads the first bit, closes its input, THEN answers: the second bit meets a pipe nobody reads, always. (One
        # that closed it and wrote "0" before any bit raced the first one: its unasked line could be read first and be
        # bad_answer, as on macOS Intel 3.9 on 20632df)
        text = "import os,sys,time\nsys.stdin.readline()\nos.close(0)\nprint(0, flush=True)\ntime.sleep(60)\n"
        with self.assertRaises(IsolationRefused) as c:
            run_isolation_test(self.script("h.py", HONEST), self.script("shut.py", text), env=ENV, rounds=8,
                               round_timeout=20)
        self.assertEqual(str(c.exception), "exited: B")

    def test_the_time_limit_of_a_round_is_the_one_given(self):
        # no clock is read here: a slower machine only makes the first one later and the second has 23 seconds to start
        h = self.script("h.py", HONEST)
        late = self.script("late.py", "import sys,time\nfor k, l in enumerate(sys.stdin):\n"
                           " if k == 0: time.sleep(float(sys.argv[1]))\n print(0, flush=True)\n")
        with self.assertRaises(IsolationRefused) as c:   # shorter than the default: an answer after 3 seconds is late
            run_isolation_test(h, late + ["3"], env=ENV, rounds=8, round_timeout=0.5)
        self.assertEqual(c.exception.reason, "timeout")
        # longer than the default: an answer after 7 seconds is in time
        self.assertEqual(run_isolation_test(h, late + ["7"], env=ENV, rounds=200, round_timeout=30).rounds, 200)

    @unittest.skipUnless(sys.platform.startswith("linux"), "bwrap is a Linux sandbox")
    def test_a_sandbox_without_die_with_parent_is_stopped_too(self):
        box = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--bind", self.d, self.d, "--"]
        if not shutil.which("bwrap") or subprocess.run(box + ["true"], capture_output=True).returncode != 0:
            if os.environ.get("NUCLEO_REQUIRE_BWRAP") == "1":
                self.fail("bwrap is required here and does not run")
            self.skipTest("bwrap not installed or not allowed to make a namespace")
        t = time.time()
        with self.assertRaises(IsolationRefused) as c:
            run_isolation_test(self.script("h.py", HONEST),
                               self.marked("boxed", "print(0, flush=True)\nwhile True: time.sleep(1)\n"),
                               env=ENV, rounds=8, round_timeout=SLOW, wrapper_b=box)
        self.assertEqual(c.exception.reason, "timeout")
        self.assertLess(time.time() - t, 30)
        self.assertEqual(len(self.started()), 1)
        time.sleep(0.2)
        self.assert_gone()


if __name__ == "__main__":
    unittest.main()
