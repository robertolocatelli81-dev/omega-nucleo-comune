# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Rule "A private key on the command line" of README.md. Every key here is invented: a hash of a word. Positive control: the
search finds each of them in the errors of argparse itself."""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import random
import tempfile
import time
import unittest
from unittest import mock

import _common  # noqa: F401
from nucleo import arguments as A


def raw(tag, n):
    return hashlib.shake_256(tag.encode()).digest(n)


def b64(tag, n):
    return base64.b64encode(raw(tag, n)).decode()


def pem(body, width, label="PRIVATE KEY", end="\n"):
    lines = [body[i:i + width] for i in range(0, len(body), width)]
    return end.join(["-----BEGIN " + label + "-----", *lines, "-----END " + label + "-----"])


def keys(tag):
    """name -> (the text given, the secret part as it would come out, without white space)"""
    hexa, body, url = raw(tag, 32).hex(), b64(tag, 48), base64.urlsafe_b64encode(raw(tag, 32)).decode().rstrip("=")
    two, numbers = [hexa[i:i + 2] for i in range(0, 64, 2)], json.dumps(list(raw(tag, 64)))
    stellar = "S" + base64.b32encode(raw(tag, 35)).decode()[:55]
    out = {"pem " + str(w): (pem(body, w), body) for w in (16, 32, 64)}
    out.update({
        "pem crlf": (pem(b64(tag, 121), 64, "EC PRIVATE KEY", "\r\n"), b64(tag, 121)),
        "pem escaped": (pem(body, 64, end="\\n"), body), "pem cut": (pem(body, 64)[:70], body[:42]),
        "pem one line": (pem(body, 64, end=""), body),
        "body, short end": ("\n".join(b64(tag, 50)[i:i + 32] for i in range(0, 68, 32)), b64(tag, 50).rstrip("=")),
        "body alone": ("\n".join(body[i:i + 32] for i in range(0, 64, 32)), body),
        "hex": (hexa, hexa), "HEX": (hexa.upper(), hexa.upper()), "0x": ("0x" + hexa, hexa),
        "base64": (b64(tag, 32), b64(tag, 32)), "base64url": (url, url),
        "slash first": ("/" + b64(tag, 31), "/" + b64(tag, 31)),
        "hex-hex": (hexa[:32] + "-" + hexa[32:],) * 2, "stellar": (stellar, stellar),
        "groups": (" ".join(hexa[i:i + 8] for i in range(0, 64, 8)), hexa),
        "pairs": (":".join(two), ":".join(two)),
        "0x pairs": (", ".join("0x" + x for x in two), ",".join("0x" + x for x in two)),
        "decimal": (numbers, numbers.replace(" ", "")[1:-1]),
        "jwk": (json.dumps({"kty": "OKP", "crv": "Ed25519", "d": url}), url)})
    return out


SEEDS = ["an invented key %d" % i for i in range(40)]
SPLIT = ("pem 16", "pem 32", "pem 64", "pem crlf", "groups", "0x pairs", "decimal")   # recognised as many arguments too


def comes_out(secret, text):
    flat = A._GAP.sub("", text)
    return any(secret[i:i + 20] in flat for i in range(len(secret) - 19))


class Parser(A.KeyParser):
    public = ("--pubkey",)


def parser(cls):
    p = cls(prog="x")
    p.add_argument("--pubkey")
    p.add_argument("--n", type=int)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("read", "other"):
        s = sub.add_parser(name)
        s.add_argument("file")
        s.add_argument("--out")
        s.add_argument("--kind", choices=("a", "b"))
        if name == "other":
            s.add_argument("--pubkey")
    return p


def run(cls, argv):
    """(the exit status, or None when the arguments were read; what was written)"""
    out = io.StringIO()
    with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
        try:
            parser(cls).parse_args(argv)
        except SystemExit as e:
            return e.code, out.getvalue()
    return None, out.getvalue()


class Arguments(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        os.chdir(self.d)

    def test_every_form_in_every_place(self):
        there = os.path.join(self.d, "name.json")
        for tag in SEEDS:
            for name, (k, secret) in keys(tag).items():
                self.assertGreaterEqual(len(secret), 42, name)
                for arg in (k, "--out=" + k, "a=" + k, "--key=a=" + k, k + "=x.json", there + " " + k,
                            there + "," + k, there + "=" + k, there + "\n" + k, "no/such/a.json " + k):
                    if arg == k + "=x.json" and (name in ("pem cut", "slash first") or name.startswith("body")):
                        continue
                    if arg.startswith((there, "no/")) and name.startswith("body") and not arg.startswith(there + "="):
                        continue   # declared: lines without BEGIN have to be the whole argument
                    with self.subTest(form=name, place=arg.replace(k, "KEY")):
                        found = A.private_keys(["verify", "x.json", arg, "--n", "5"])
                        self.assertTrue(found)
                        self.assertTrue(A.repeats(secret, found))
                        self.assertTrue(A.repeats("error: " + repr(k), found))

    def test_split_by_the_shell(self):
        for tag in SEEDS:
            for name in SPLIT:
                k, secret = keys(tag)[name]
                for before in ([], ["verify"], ["--out"], ["--pubkey"]):
                    found = A.private_keys([*before, *k.split(), "x.json"], ["--pubkey"])
                    self.assertTrue(found and A.repeats(secret, found), (name, before))

    def test_argparse(self):
        """the key is in no message, and the command does not go on; argparse itself repeats it (positive control)"""
        repeated = set()
        for name, (k, secret) in keys("argparse").items():
            for argv in ([k], ["read", k], ["read", "f", k], ["read", "f", "--kind", k], ["read", "f", "--kind=" + k],
                         ["--n", k, "read", "f"], ["read", "f", "--out", k], ["read", "f", "--no=" + k],
                         ["read", *k.split()], ["read", "f", "--pubkey", k]):
                with self.subTest(form=name, argv=[a.replace(k, "KEY") for a in argv]):
                    code, text = run(Parser, argv)
                    if name.startswith("body") and k not in argv and not any(a.endswith("=" + k) for a in argv):
                        continue   # declared: each line an argument of its own
                    self.assertEqual(code, 2)
                    self.assertFalse(comes_out(secret, text), text)
                    if comes_out(secret, run(argparse.ArgumentParser, argv)[1]):
                        repeated.add(name)
        self.assertEqual(repeated, set(keys("argparse")))

    def test_public_values(self):
        hexa, url = keys("p")["hex"][0], keys("p")["base64url"][0]
        for v in (hexa, url, "ed25519=" + url, "a note on " + hexa, "two " + hexa + " " + hexa):
            self.assertEqual(run(Parser, ["--pubkey", v, "read", "f"]), (None, ""))
            self.assertEqual(run(Parser, ["--pubkey=" + v, "other", "--pubkey", v, "f"]), (None, ""))
            self.assertEqual(A.private_keys(["check", v, "f"], [1]), [])
            self.assertTrue(A.private_keys(["check", v, "f"], [0, 2]))
            self.assertTrue(A.private_keys(["--pubkey", v, v], ["--pubkey"]))     # the value after it alone
            self.assertTrue(A.private_keys(["--pubkey=" + v, v], ["--pubkey"]))
        for name in ("pem 64", "pem 16", "pem escaped"):
            self.assertEqual(run(Parser, ["--pubkey", keys("p")[name][0], "read", "f"])[0], 2)
        # an option of another subcommand: argparse would repeat its value, which the usage here does not take as public
        code, text = run(Parser, ["read", "f", "--pubkey", hexa])
        self.assertEqual((code, comes_out(hexa, text)), (2, False))
        # an error about something else stays as it is
        code, text = run(Parser, ["--pubkey", hexa, "read", "f", "--kind", "c"])
        self.assertEqual(code, 2)
        self.assertIn("invalid choice: 'c'", text)
        self.assertIn("argument --n: invalid int", run(Parser, ["--pubkey", hexa, "--n", "q", "read", "f"])[1])
        self.assertTrue(A.private_keys([hexa, "f", "--pubkey"], ["--pubkey"]))

    def test_what_is_no_key(self):
        folder = os.path.join(self.d, "Ledgers Of The Company", "AcmeCorporation", "AuditYear2026", "year=2026")
        os.makedirs(folder)
        hexa = keys("n")["hex"][0]
        for arg in ("", "-", "--", "x.json", "no/such/Folder/Of/The/Main/Account/Of/Acme/In/2026/ledger.jsonl",
                    "N" * 30 + "n" * 30 + ".jsonl", "/data/ledgers/of/two/thousand/twentysix/acme/main",
                    "signed_tip_of_the_ledger_of_the_main_account_2026", "f" * 42, os.path.join(folder, "m" * 50),
                    os.path.join(folder, "My Report, v2 (1).json"), os.path.join(folder, "Report " + "a" * 9),
                    "checkout=" + os.path.join(folder, "My Report.json"), "--out=" + folder, "payment=" + folder,
                    os.path.join(".", hexa), "--key=payment=" + os.path.join(folder, "New"), "sha256=" + "f" * 42,
                    "https://tsa.example.org/Api/V2/TimeStampOfTheMainAuthority2026", "IT DE ES FR", "1700000000",
                    "Compliance evidence of the third quarter of 2026 for the main ledger", "2026-12-31T21:00:00+01:00",
                    "arn:aws:kms:eu-central-1:000000000000:key/8f1c2d3e-0000-4000-8000-000000000000",
                    "T" + "Q" * 55, "S" + "Q" * 54, "aB" * 21, "f" * 42 + "z", "a." + "aB" * 30,
                    "/no/such/" + "f" * 64, " ".join(["cafe"] * 11) + ".json",
                    "Main-Report of-the-Company-of-The-Main-Account-of-2026",
                    "S" + "Q" * 56, "abandon " * 23 + "art", "evidence-of-the-third-quarter 2026-final-version",
                    os.path.join(folder, "evidence-of-the-third-quarter 2026-final-version"),
                    ",".join(str(i) for i in range(30))):
            self.assertEqual(A.private_keys([arg]), [], arg)
            self.assertEqual(A.private_keys(["verify", "x.json", arg, "--n", "5"]), [], arg)
        self.assertTrue(A.private_keys([hexa[:32] + " " + hexa[32:] + "=x.json"]))
        self.assertEqual(A.private_keys(["1700000000"] * 6), [])     # numbers, each an argument of its own
        with open(hexa, "wb"):
            pass
        self.assertEqual(A.private_keys([hexa, "--out=" + hexa, "a=" + hexa]), [])     # it is there: a name like another
        os.unlink(hexa)
        for arg in (hexa, "f" * 43, "aB" * 21 + "a", ",".join("7" * 31), hexa + "=" + self.d, "\\\\.\\pipe\\ " + hexa):
            self.assertTrue(A.private_keys([arg]), arg)

    def test_words_and_names_by_chance(self):
        """arguments of everyday shapes, made by chance with a fixed seed: none is a key"""
        rnd = random.Random(20270101)
        words = ("ledger report Audit Main account of the 2026 Q4 final signed bundle payment checkout key state acme IT eu "
                 "deadbeef 12 1700000000 cafe add be").split()
        for _ in range(20000):
            some = [rnd.choice(words) for _ in range(rnd.randint(1, 5))]
            arg = rnd.choice(("", "--out=", "name=")) + rnd.choice(" _/-.").join(some)
            arg += rnd.choice((".json", ".jsonl", ".pem"))
            self.assertEqual(A.private_keys([arg, "-n", str(rnd.randint(0, 10**12))]), [], arg)

    def test_a_windows_pipe_is_not_looked_at(self):
        pipe = "\\\\.\\pipe\\" + "Ledger"
        with mock.patch.object(A.os, "name", "nt"), mock.patch.object(A.os.path, "lexists", return_value=False) as look:
            self.assertEqual(A.private_keys([pipe, pipe.replace("\\", "/").upper(), pipe + "\\a.b-" + "f" * 64]), [])
            for arg in (pipe + " " + "f" * 64, pipe[:9] + " " + "f" * 64, pipe + "," + "f" * 64):   # a key after the name
                self.assertTrue(A.private_keys([arg]), arg)
            look.assert_not_called()
            A.private_keys(["x"])
            look.assert_called()

    def test_repeats(self):
        hexa = keys("r")["hex"][0]
        self.assertTrue(A.repeats("x " + hexa[7:27], [hexa]) and A.repeats(hexa[-20:], [hexa]))
        self.assertTrue(A.repeats(hexa[:10] + "\n " + hexa[10:20], [hexa]))
        self.assertTrue(A.repeats(hexa[:10] + "\\\\n" + hexa[10:20], [hexa]))
        self.assertFalse(A.repeats("x " + hexa[7:26], [hexa]))
        self.assertFalse(A.repeats(hexa, []))

    def test_a_str_is_no_list(self):
        """a str is a list of letters, in which there is never a key"""
        with self.assertRaises(TypeError):
            A.private_keys(keys("t")["hex"][0])

    def test_the_arguments_of_the_process(self):
        with mock.patch.object(A.sys, "argv", ["x", keys("s")["hex"][0]]):
            self.assertIn(A.KEY_AS_ARGUMENT, run(Parser, None)[1].replace("\n", " "))

    def test_one_parser_in_two_threads(self):
        """while one thread asks for the keys of its arguments another one parses: each gets its own arguments"""
        p, ask = parser(Parser), A.private_keys

        def other(argv, public=()):
            if argv[-1] == "mine.json":
                p.parse_args(["read", "another.json"])
            return ask(argv, public)
        with mock.patch.object(A, "private_keys", other):
            self.assertEqual(p.parse_args(["read", "mine.json"]).file, "mine.json")

    def test_hostile_arguments_end(self):
        """no text of 128 KiB (the longest argument of Linux) takes more than some seconds; run by tests/timed.py"""
        for piece in ("a", "A1", "=", "a=", "a ", "0x1,", "-----BEGIN ", "-----BEGIN-----END", "-----END", "/", "a/", ".a",
                      "\\n", "f" * 42 + " "):
            A.private_keys([(piece * (1 << 17))[:1 << 17]])
        start = time.monotonic()
        A.private_keys(["-----BEGIN " + "\\" * (1 << 17)])   # a minute and more if each "\" starts a search
        self.assertLess(time.monotonic() - start, 20)


if __name__ == "__main__":
    unittest.main()
