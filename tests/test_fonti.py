# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""fonti.py (README "Sources that move", omega-sources/1): the closed format, the value of each kind, the exit codes.
No test goes on the network: the requests are answered by a table."""
import copy
import hashlib
import http.client
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import _common
import fonti as F

GOOD = {"format": "omega-sources/1", "sources": [
    {"id": "liboqs", "kind": "github-release", "ref": "open-quantum-safe/liboqs", "pinned": "0.16.0", "why": "SLH-DSA in C"},
    {"id": "acvp", "kind": "github-commit", "ref": "usnistgov/ACVP-Server@master:gen-val/json-files",
     "pinned": "c719d09ba78c" + "0" * 28, "why": "SLH-DSA vectors"},
    {"id": "composite", "kind": "ietf-draft", "ref": "draft-ietf-lamps-pq-composite-sigs", "pinned": "19 RFC",
     "why": "composite signatures"},
    {"id": "cryptography", "kind": "pypi", "ref": "cryptography", "pinned": "51.0.1", "why": "ML-DSA"},
    {"id": "kat", "kind": "url-sha256", "ref": "https://example.org/kat.json", "pinned": "a" * 64, "why": "a file"},
]}
ANSWERS = {
    "https://api.github.com/repos/open-quantum-safe/liboqs/releases/latest": {"tag_name": "0.16.0"},
    "https://api.github.com/repos/usnistgov/ACVP-Server/commits?sha=master&per_page=1&path=gen-val%2Fjson-files":
        [{"sha": "c719d09ba78c" + "0" * 28}],
    "https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/doc.json": {"rev": "19", "state": "RFC"},
    "https://pypi.org/pypi/cryptography/json": {"info": {"version": "51.0.1"}},
    ("https://example.org/kat.json", True): "a" * 64,
}


def table(answers):
    def get(url, digest=False):
        key = (url, True) if digest else url
        if key not in answers:
            raise F.Unreachable("no answer for " + url)
        return copy.deepcopy(answers[key])
    return get


def run(doc, answers=ANSWERS):
    lines = []
    rc = F.check(F.load(json.dumps(doc)), table(answers), lines.append)
    return rc, lines


class TestCheck(unittest.TestCase):
    def test_all_same(self):
        rc, lines = run(GOOD)
        self.assertEqual(rc, 0, lines)
        self.assertEqual([x.split()[0] for x in lines], ["SAME"] * 5)

    def test_each_kind_moves(self):
        moved = {
            "https://api.github.com/repos/open-quantum-safe/liboqs/releases/latest": {"tag_name": "0.17.0"},
            "https://api.github.com/repos/usnistgov/ACVP-Server/commits?sha=master&per_page=1&path=gen-val%2Fjson-files":
                [{"sha": "f" * 40}],
            "https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/doc.json":
                {"rev": "19", "state": "Expired"},
            "https://pypi.org/pypi/cryptography/json": {"info": {"version": "52.0.0"}},
            ("https://example.org/kat.json", True): "b" * 64,
        }
        for i, (key, value) in enumerate(moved.items()):
            rc, lines = run(GOOD, {**ANSWERS, key: value})
            self.assertEqual(rc, 1, lines)
            self.assertTrue(lines[i].startswith("MOVED " + GOOD["sources"][i]["id"] + " "), lines)
            self.assertIn("(" + GOOD["sources"][i]["why"] + ")", lines[i])
            self.assertEqual(sum(x.startswith("MOVED") for x in lines), 1)

    def test_unreachable_and_moved(self):
        a = dict(ANSWERS)
        del a["https://pypi.org/pypi/cryptography/json"]
        self.assertEqual(run(GOOD, a)[0], 2)
        a["https://api.github.com/repos/open-quantum-safe/liboqs/releases/latest"] = {"tag_name": "0.17.0"}
        self.assertEqual(run(GOOD, a)[0], 1)            # a move is the news, even with a source unread

    def test_answers_of_another_form_are_unreachable(self):
        key = "https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/doc.json"
        for bad in ({}, {"rev": 19, "state": "RFC"}, {"rev": "19"}, [], "19 RFC", {"rev": "", "state": "RFC"}, None):
            rc, lines = run(GOOD, {**ANSWERS, key: bad})
            self.assertEqual(rc, 2, (bad, lines))
            self.assertTrue(lines[2].startswith("UNREACHABLE composite "), lines)
        key = "https://api.github.com/repos/usnistgov/ACVP-Server/commits?sha=master&per_page=1&path=gen-val%2Fjson-files"
        for bad in ([], [{}], {"sha": "x"}, [{"sha": None}]):
            self.assertEqual(run(GOOD, {**ANSWERS, key: bad})[0], 2, bad)
        rc, lines = run(GOOD, {**ANSWERS, key: []})       # the path is not on that branch (yet)
        self.assertEqual(lines[1], "UNREACHABLE acvp no commit on master touches gen-val/json-files")

    def test_commit_without_path_and_quoting(self):
        doc = {"format": "omega-sources/1", "sources": [
            {"id": "x", "kind": "github-commit", "ref": "o/r@feat/a b", "pinned": "1" * 40, "why": "w"}]}
        with self.assertRaises(F.Refused):
            F.load(json.dumps(doc))                    # a space is not in a branch name here
        doc["sources"][0]["ref"] = "o/r@feat/a"
        rc, lines = run(doc, {"https://api.github.com/repos/o/r/commits?sha=feat%2Fa&per_page=1": [{"sha": "1" * 40}]})
        self.assertEqual(rc, 0, lines)


class TestClosedFormat(unittest.TestCase):
    def refused(self, doc):
        with self.assertRaises(F.Refused, msg=json.dumps(doc)[:200]):
            F.load(doc if isinstance(doc, str) else json.dumps(doc))

    def test_good_loads(self):
        self.assertEqual(len(F.load(json.dumps(GOOD))), 5)

    def test_shapes_refused(self):
        self.refused([])
        self.refused({"format": "omega-sources/1"})
        self.refused({**GOOD, "extra": 1})
        self.refused({**GOOD, "format": "omega-sources/2"})
        self.refused({**GOOD, "sources": []})
        self.refused({**GOOD, "sources": [GOOD["sources"][0]] * 201})
        self.refused({**GOOD, "sources": [GOOD["sources"][0], GOOD["sources"][0]]})          # id repeated
        self.refused('{"format": "omega-sources/1", "format": "omega-sources/1", "sources": []}')  # duplicate member
        self.refused('{"format": "omega-sources/1", "sources": [' + "[" * 400 + "]" * 400 + "]}")

    def test_generative_every_member(self):
        rnd = random.Random(20261212)
        values = [None, True, 0, 1.5, [], {}, "", "x" * 301, "a\nb", "a\x00", "a\u2028", "a\x85", " ", " a", "a ", "\ta"]
        for i, s in enumerate(GOOD["sources"]):
            for k in F.SOURCE_KEYS:
                for v in values:
                    d = copy.deepcopy(GOOD)
                    d["sources"][i][k] = v
                    self.refused(d)
            d = copy.deepcopy(GOOD)
            d["sources"][i]["new"] = "x"
            self.refused(d)
            d = copy.deepcopy(GOOD)
            del d["sources"][i][rnd.choice(F.SOURCE_KEYS)]
            self.refused(d)
            for kind in F.KINDS:                       # a pin or a ref of another kind
                if kind != s["kind"]:
                    d = copy.deepcopy(GOOD)
                    d["sources"][i]["kind"] = kind
                    try:
                        F.load(json.dumps(d))
                    except F.Refused:
                        continue
                    self.assertIn((s["kind"], kind), {("github-release", "pypi"), ("pypi", "github-release")}, d)

    def test_refs_and_pins(self):
        for kind, ref in (("url-sha256", "http://example.org/x"), ("url-sha256", "file:///etc/passwd"),
                          ("github-release", "owner"), ("github-release", "o/r/x"), ("ietf-draft", "rfc9864"),
                          ("pypi", "-x"), ("github-commit", "o/r")):
            d = copy.deepcopy(GOOD)
            src = next(s for s in d["sources"] if s["kind"] == kind)
            src["ref"] = ref
            self.refused(d)
        for kind, pin in (("github-commit", "C719" + "0" * 36), ("github-commit", "0" * 39), ("ietf-draft", "19"),
                          ("ietf-draft", "7 Active"), ("url-sha256", "A" * 64)):
            d = copy.deepcopy(GOOD)
            next(s for s in d["sources"] if s["kind"] == kind)["pinned"] = pin
            self.refused(d)


class TestCommandLine(unittest.TestCase):
    def cli(self, *args, content=None):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "SOURCES.json")
            if content is not None:
                with open(p, "wb") as f:
                    f.write(content)
            r = subprocess.run([sys.executable, os.path.join(_common.ROOT, "fonti.py"), *[a.replace("@", p) for a in args]],
                               capture_output=True, env=dict(os.environ, PYTHONIOENCODING="cp1252"))
            return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")

    def test_refused_before_any_request(self):
        self.assertEqual(self.cli("check", "@", content=b'{"format": "x"}')[0], 3)
        self.assertEqual(self.cli("check", "@", content=b"\xff")[0], 3)
        self.assertEqual(self.cli("check", "@", content=b" " * ((1 << 20) + 1))[0], 3)
        self.assertEqual(self.cli("check", "@")[0], 3)                      # missing file
        self.assertEqual(self.cli("verify", "@", content=json.dumps(GOOD).encode())[0], 3)
        self.assertEqual(self.cli()[0], 3)

    def test_fetch_refuses_other_schemes(self):
        from unittest import mock

        def no_network(*a, **k):
            raise AssertionError("a request was opened for a URL that is not https")
        with mock.patch.object(F.urllib.request, "build_opener", no_network):
            for url in ("http://example.org/", "file:///etc/hosts", "ftp://example.org/", "HTTP://example.org/"):
                with self.assertRaises(F.Unreachable) as e:
                    F.fetch(url)
                self.assertEqual(str(e.exception), "not https", url)

    def test_redirect_to_another_scheme_is_refused(self):
        h = F._HttpsOnly()
        with self.assertRaises(F.Unreachable):
            h.redirect_request(None, None, 302, "Found", {}, "http://example.org/")


class TestFetch(unittest.TestCase):
    """fetch() with the network replaced: where the token goes, a broken or too large answer (NEMESIS 2026-12-12)."""

    def opener(self, answer):
        sent = []

        class Opener:
            def open(self, req, timeout=None):
                sent.append(req)
                if isinstance(answer, Exception):
                    raise answer
                return answer
        real = F.urllib.request.build_opener
        F.urllib.request.build_opener = lambda *a: Opener()
        self.addCleanup(setattr, F.urllib.request, "build_opener", real)
        return sent

    class Body:
        def __init__(self, chunks):
            self.chunks = list(chunks)

        def read(self, n):
            return self.chunks.pop(0) if self.chunks else b""

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def test_the_token_goes_to_api_github_com_only(self):
        os.environ["GITHUB_TOKEN"] = "t0k"  # noqa: S105 - a test value
        self.addCleanup(os.environ.pop, "GITHUB_TOKEN", None)
        for url, has in (("https://api.github.com/x", True), ("https://pypi.org/pypi/x/json", False),
                         ("https://api.github.com.example.org/x", False)):
            sent = self.opener(self.Body([b"{}"]))
            F.fetch(url)
            self.assertEqual(sent[0].get_header("Authorization"), "Bearer t0k" if has else None, url)

    def test_a_redirect_away_from_api_github_com_drops_the_token(self):
        req = F.urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t0k"})
        for new, has in (("https://api.github.com/repositories/1/x", True), ("https://codeload.github.com/x", False),
                         ("https://evil.example/x", False)):
            r = F._HttpsOnly().redirect_request(req, None, 302, "Found", {}, new)
            self.assertEqual(r.get_header("Authorization"), "Bearer t0k" if has else None, new)

    def test_a_broken_answer_is_unreachable(self):
        for e in (http.client.IncompleteRead(b"x"), http.client.BadStatusLine("HTTX"), http.client.LineTooLong("x")):
            self.opener(e)
            with self.assertRaises(F.Unreachable):
                F.fetch("https://api.github.com/x")

    def test_an_answer_shorter_than_its_content_length_is_unreachable(self):
        """a cut file has another SHA-256: it would be told as a source that changed"""
        for declared, body, digest, want in ((3, b"abc", True, hashlib.sha256(b"abc").hexdigest()), (9, b"abc", True, None),
                                             (2, b"{}", False, {}), (3, b"{}", False, None), (None, b"{}", False, {})):
            head = b"" if declared is None else b"Content-Length: %d\r\n" % declared
            sock = mock.Mock(makefile=lambda *a, raw=b"HTTP/1.1 200 OK\r\n" + head + b"\r\n" + body: io.BytesIO(raw))
            answer = http.client.HTTPResponse(sock)
            answer.begin()
            self.opener(answer)
            with self.subTest(declared=declared, body=body):
                if want is None:
                    with self.assertRaises(F.Unreachable):
                        F.fetch("https://x.example/f", digest=digest)
                else:
                    self.assertEqual(F.fetch("https://x.example/f", digest=digest), want)

    def test_too_large_answers_are_unreachable(self):
        self.opener(self.Body([b" " * ((16 << 20) - 2), b"{}"]))
        self.assertEqual(F.fetch("https://api.github.com/x"), {})          # 16 MiB of JSON is read
        self.opener(self.Body([b" " * (16 << 20), b"{}"]))
        with self.assertRaises(F.Unreachable):
            F.fetch("https://api.github.com/x")
        self.opener(self.Body([b"a" * (64 << 20)]))
        big = __import__("hashlib").sha256(b"a" * (64 << 20)).hexdigest()
        self.assertEqual(F.fetch("https://x.example/f", digest=True), big)
        self.opener(self.Body([b"a" * (64 << 20), b"a"]))
        with self.assertRaises(F.Unreachable):
            F.fetch("https://x.example/f", digest=True)

    def test_c1_controls_and_line_separators_are_refused(self):
        for ch in ("\x7f", "\x85", "\x9f", "\u2028", "\u2029"):
            doc = copy.deepcopy(GOOD)
            doc["sources"][0]["why"] = "a" + ch + "b"
            with self.assertRaises(F.Refused, msg=repr(ch)):
                F.load(json.dumps(doc))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFO on this system")
    def test_a_fifo_is_refused_without_blocking(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = os.path.join(d, "f")
        os.mkfifo(p)
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(F.__file__), "fonti.py"), "check", p],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual((r.returncode, "not a regular file" in r.stderr), (3, True), r.stderr)


if __name__ == "__main__":
    unittest.main()
