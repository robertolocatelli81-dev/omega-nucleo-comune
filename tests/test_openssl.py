# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "A check by openssl", with the openssl of the system, and an openssl written here that fails as asked."""
import base64
import datetime
import functools
import hashlib
import itertools
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from fractions import Fraction
from unittest import mock

import _common  # noqa: F401
from nucleo import ed25519_order as eo
from nucleo import openssl as O

ENV = dict(os.environ)
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
       "authorityKeyIdentifier = none\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n"
       "subjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n[ ca0 ]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
       "keyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n"
       "[ req ]\ndistinguished_name = dn\n[ dn ]\n")
DIGEST = "ab" * 32
AT = "2026-12-21"   # the day rule 6 judges the keys on


def run(args):
    return O.run_openssl(args, env=ENV, timeout=60)


def _openssl3():
    try:
        v = run(["version"]).stdout.split()
    except O.NotRun:
        return False
    return v[0] == b"OpenSSL" and int(v[1].split(b".")[0]) >= 3


class Answers(unittest.TestCase):
    """rule 1"""

    def reason(self, returncode=0, stderr=b"", error=None, windows=False):
        done = subprocess.CompletedProcess(["openssl"], returncode, b"", stderr)
        with mock.patch.object(O, "run_program", side_effect=error, return_value=done), \
                mock.patch.object(O.os, "name", "nt" if windows else "posix"):
            try:
                O.run_openssl(["ts", "-verify", "-passin", "pass:CANARY"], env={}, timeout=5)
            except O.NotRun as e:
                self.assertIn(e.reason, O.NOT_RUN)
                self.assertNotIn("CANARY", "%s %r %r" % (e, e, e.__cause__))
                return e.reason
        return None

    def test_every_reason(self):
        late = subprocess.TimeoutExpired(["openssl", "CANARY"], 5)
        for want, case in (
                           ("absent", {"error": FileNotFoundError("CANARY")}), ("timeout", {"error": late}),
                           ("not_started", {"error": OSError(11, "CANARY")}), ("not_started", {"error": OSError("CANARY")}),
                           ("crashed", {"returncode": -11}), ("crashed", {"returncode": 0xC0000005, "windows": True}),
                           ("not_started", {"returncode": 127}), ("not_started", {"returncode": 126}),
                           ("no_answer", {"returncode": 0xC0000005}), ("no_answer", {"returncode": 1}), ("no_answer", {}),
                           (None, {"returncode": 1, "stderr": b"Using configuration from x\nVerification: FAILED\n"}),
                           (None, {"returncode": 1, "stderr": b"Verification: FAILED\r\n", "windows": True}),
                           ("no_answer", {"returncode": 127, "windows": True})):
            self.assertEqual(self.reason(**case), want, case)

    def test_unknown_option_in_the_words_of_each(self):
        for said in (b"verify: Unknown option: -x\n", b"unknown option '-x'\n", b"ts: Unrecognized flag propquery\n",
                     b"Unknown option: -x", b"ts: Option unknown option -x\n",
                     b"usage: verify [-CAfile file]\n",                                     # LibreSSL 4.4.1
                     b"WARNING: can't open config file: /etc/ssl/libressl.cnf\nusage:\nts -query [-md4]\n",
                     b"ERROR: ld.so: object 'x' from LD_PRELOAD ignored.\nverify: Unknown option: -x\n"):
            self.assertEqual(self.reason(1, said), "unknown_option", said)
            self.assertIsNone(self.reason(0, said + b"\nVerification: OK\n"), said)      # it answered
        for said in (b"Verification: FAILED\nunknown option -x\n", b" unknown option", b"the unknown option",
                     b"unknown optional"):
            self.assertNotEqual(self.reason(1, said), "unknown_option", said)         # a token's own text is no usage error
        self.assertIsNone(self.reason(1, b"Verification: FAILED\nunknown option -x\n"))

    def test_a_configuration_openssl_cannot_read(self):
        """openssl exits 1 before it looks at the token: no verdict, so no check"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.cnf")
            with open(p, "w", encoding="utf-8") as f:
                f.write("x = 1\n[ broken\n")
            with self.assertRaises(O.NotRun):
                O.run_openssl(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", p, "-CAfile", p],
                              env=dict(ENV, OPENSSL_CONF=p), timeout=60)

    def test_exit_0_is_not_an_ok(self):
        """LibreSSL 4.4.1 with OPENSSL_CONF on the configuration of OpenSSL 3 does nothing and exits 0, for every command"""
        def ran(args, out=b"", err=b""):
            with mock.patch.object(O, "run_program", return_value=subprocess.CompletedProcess([], 0, out, err)):
                try:
                    return O.run_openssl(args, env={}, timeout=5).returncode
                except O.NotRun as e:
                    return e.reason
        for args in (["verify", "x"], ["ts", "-verify"], ["cms", "-verify"]):
            self.assertEqual(ran(args, err=b"Error configuring OpenSSL\n1:error:x\n"), "not_started", args)
        self.assertEqual(ran(["verify", "x"]), "no_answer")
        self.assertEqual(ran(["verify", "x"], b"x: OK\r\n"), 0)
        self.assertEqual(ran(["version"]), 0)

    def test_one_str_is_no_list(self):
        with self.assertRaises(TypeError):
            O.run_openssl("version", env={}, timeout=5)

    def test_a_batch_file_on_windows(self):
        with mock.patch.object(O.os, "name", "nt"), mock.patch.object(O, "which_absolute", lambda n: "C:\\x\\openssl.BAT"):
            with self.assertRaises(O.NotRun) as c:
                O.run_openssl(["version"], env={}, timeout=5)
        self.assertEqual(c.exception.reason, "not_started")

    def test_the_options_of_a_chain_check(self):
        """-auth_level alone is not enough: OpenSSL 1.1.1 knows it and accepts SHA-1 there; it must be NotRun. Level 2
        (0.8.0): at level 1 RSA of 1024 bits passed"""
        self.assertEqual(O.CHAIN, ("-auth_level", "2", "-propquery", ""))
        try:
            v = run(["version"]).stdout
        except O.NotRun:
            self.skipTest("no openssl here")
        if not v.startswith(b"OpenSSL 3") and not v.startswith(b"OpenSSL 4"):
            with self.assertRaises(O.NotRun) as c:
                run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", "absent.tsr", "-CAfile", "absent.pem"])
            self.assertEqual(c.exception.reason, "unknown_option")
            with self.assertRaises(O.NotRun) as c:
                run(["verify", *O.CHAIN, "-CAfile", "absent.pem", "absent.pem"])
            self.assertEqual(c.exception.reason, "unknown_option")

    @unittest.skipIf(os.name == "nt", "a signal is POSIX's; the NTSTATUS exit is test_every_reason's")
    def test_a_program_that_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "openssl")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/sh\nkill -SEGV $$\n")
            os.chmod(p, 0o700)
            with mock.patch.dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"]):
                with self.assertRaises(O.NotRun) as c:
                    run(["version"])
            self.assertEqual(c.exception.reason, "crashed")


class Certificates(unittest.TestCase):
    """rule 4: the blocks openssl reads, and nothing else"""
    C = b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"

    def test_blocks(self):
        x = self.C.replace(b" CERT", b" X509 CERT")
        for pem, n in ((self.C, 1), (self.C * 2, 2), (b"text\n" + self.C + b"text\n" + x, 2),
                       (self.C.replace(b"\n", b"\r\n") * 2, 2),
                       (b"", 0), (self.C + self.C.replace(b" CERT", b" TRUSTED CERT"), 0), (self.C * 2 + b" " + self.C, 0),
                       (self.C * 2 + b"-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n", 0),
                       (self.C * 2 + b"-----BEGIN CERTIFICATE-----\nAA==\n", 0)):
            self.assertEqual(len(O._certificates(pem)), n, pem)

    def test_begin_lines_without_end(self):
        """0.9.1: a file of BEGIN lines that no END follows is answered in the time of its size (the search of each
        block's END went to the end of the file: 2.2 s for 4000 lines, 35 s for 16000)"""
        begin, end = b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----\n"
        for pem in (begin * 16000, self.C + begin * 16000, begin * 16000 + b"-----END X509 CRL-----\n",
                    begin * 16000 + b" " + end, begin * 16000 + b"-----END CERTIFICATE\n"):
            t = time.monotonic()
            self.assertEqual(O._certificates(pem), [], pem[-40:])
            self.assertLess(time.monotonic() - t, 5, pem[-40:])
        self.assertEqual(len(O._certificates(self.C * 16000)), 16000)   # the blocks openssl reads stay
        self.assertEqual(O._certificates(begin * 3 + end), [])           # one END for three BEGIN: not these blocks alone
        self.assertEqual(O.admitted_certificates(begin * 16000, at=AT), (b"", ["not a file of certificates alone"]))


@unittest.skipUnless(_openssl3() or os.environ.get("NUCLEO_REQUIRE_OPENSSL3"), "OpenSSL 3.0 or later is needed")
class Chains(unittest.TestCase):
    """rules 2, 3 and 4 on real chains: RSA, for ECDSA has no MD5 identifier; no key identifiers, so the name alone links"""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.put("ext.cnf", EXT.encode())

    def p(self, name):
        return os.path.join(self.d, name)

    def put(self, name, data):
        with open(self.p(name), "wb") as f:
            f.write(data)
        return self.p(name)

    def pem(self, name):
        with open(self.p(name + ".crt"), "rb") as f:
            return f.read()

    def do(self, *args):
        r = run(list(args))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    KEYS = {"rsa1024": ["RSA", "rsa_keygen_bits:1024"], "rsa2048": ["RSA", "rsa_keygen_bits:2048"],
            "rsa1904": ["RSA", "rsa_keygen_bits:1904"],
            "p256": ["EC", "ec_paramgen_curve:P-256"], "p384": ["EC", "ec_paramgen_curve:P-384"],
            "secp256k1": ["EC", "ec_paramgen_curve:secp256k1"], "bp256": ["EC", "ec_paramgen_curve:brainpoolP256r1"],
            "bp384": ["EC", "ec_paramgen_curve:brainpoolP384r1"], "bp512": ["EC", "ec_paramgen_curve:brainpoolP512r1"]}

    def cert(self, name, cn, ext, by=None, md="sha256", key=None, days="2"):
        if key is None:
            self.do("genrsa", "-out", self.p(name + ".key"), "2048")
        else:
            self.do("genpkey", "-algorithm", self.KEYS[key][0], "-pkeyopt", self.KEYS[key][1], "-out", self.p(name + ".key"))
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out",
                self.p(name + ".csr"))
        signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
        self.do("x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-" + md, "-days", days,
                "-extfile", self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))

    def check(self, leaf, cas, untrusted=b"", extra=b""):
        """what a work does: its whole check, then again on the subset"""
        ca = self.put("cas.pem", b"".join(self.pem(c) for c in cas) + extra)
        opts = ["-untrusted", self.put("up.pem", untrusted)] if untrusted else []

        def whole(anchors):
            return run(["verify", *O.CHAIN, "-CAfile", anchors, "-no-CApath", "-no-CAstore", *opts,
                        self.p(leaf + ".crt")]).returncode == 0
        first = whole(ca)
        if first:
            return first, True
        some = O.anchors_above(self.p(leaf + ".crt"), ca, opts, self.d, run)
        return first, bool(some) and whole(some)

    def test_md5_and_sha1(self):
        self.cert("root", "r", "ca")
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            self.cert("sub", "s", "ca", "root", md)
            self.cert("tsa", "t", "tsa", "sub")
            self.assertEqual(self.check("tsa", ["root"], self.pem("sub"))[1], want, md)
            if md != "sha256":                               # LOOSE, the second run of rule 6, refuses them too
                got = run(["verify", *O.LOOSE, "-CAfile", self.p("root.crt"), "-no-CApath", "-no-CAstore", "-untrusted",
                           self.put("up.pem", self.pem("sub")), self.p("tsa.crt")])
                self.assertEqual(got.returncode, 2, (md, got.stderr))
        self.cert("old", "o", "ca", None, "md5")             # the anchor's signature on itself is not read
        self.cert("tsa", "t", "tsa", "old")
        self.assertTrue(self.check("tsa", ["old"])[1])

    def test_the_order_decides_nothing(self):
        for n in ("root", "twin"):
            self.cert(n, "r", "ca")
        for n, by in (("sub", "root"), ("subtwin", "twin")):
            self.cert(n, "s", "ca", by)
        self.cert("tsa", "t", "tsa", "sub")
        answers = [self.check("tsa", order) for order in itertools.permutations(["root", "twin", "sub", "subtwin"])]
        self.assertEqual({a[1] for a in answers}, {True})
        self.assertIn(False, {a[0] for a in answers})        # openssl alone refuses some: the control
        self.assertEqual({self.check("tsa", order)[1] for order in itertools.permutations(["twin", "subtwin"])}, {False})
        self.cert("other", "x", "ca")
        self.assertFalse(self.check("tsa", ["other", "twin"], self.pem("sub"))[1])

    def test_two_certificates_of_one_ca(self):
        """one key and one name, two certificates: one leads to a root of the file, the other ends nowhere or is signed
        with SHA-1; and an anchor above which the token holds a certificate too"""
        self.cert("root", "r", "ca")
        self.cert("gone", "g", "ca")
        self.cert("sub", "s", "ca", "root")
        self.cert("mid", "m", "ca", "root")
        for twin, by, md in (("dead", "gone", "sha256"), ("weak", "root", "sha1"), ("long", "mid", "sha256")):
            self.do("x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key"),
                    "-set_serial", "8", "-" + md, "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "ca", "-out",
                    self.p(twin + ".crt"))
        self.cert("low", "l", "ca", "sub")
        self.cert("tsa", "t", "tsa", "sub")
        self.cert("tsa2", "t", "tsa", "low")
        for leaf, cas, up in (("tsa", ["sub", "dead", "root"], b""), ("tsa", ["sub", "weak", "root"], b""),
                              ("tsa2", ["root", "low", "weak", "sub"], self.pem("sub"))):
            answers = [self.check(leaf, order, up) for order in itertools.permutations(cas)]
            self.assertEqual({a[1] for a in answers}, {True}, cas)
            self.assertIn(False, {a[0] for a in answers}, cas)    # the control
        ca = self.put("cas.pem", b"".join(self.pem(c) for c in ("sub", "long", "mid", "root")))
        with open(O.anchors_above(self.p("tsa.crt"), ca, [], self.d, run), "rb") as f:
            self.assertEqual(f.read().split(), (self.pem("sub") + self.pem("root")).split())    # the shortest path

    def test_a_limit_of_one_of_two_certificates(self):
        """one CA, two certificates: the pathlen of one refuses a path that the other allows, in every order"""
        self.cert("root", "r", "ca")
        self.cert("sub", "s", "ca", "root")
        self.do("x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("root.key"),
                "-set_serial", "8", "-sha256", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "ca0", "-out",
                self.p("short.crt"))
        self.cert("low", "l", "ca", "sub")
        self.cert("tsa", "t", "tsa", "low")
        answers = [self.check("tsa", order) for order in itertools.permutations(["root", "sub", "short", "low"])]
        self.assertEqual({a[1] for a in answers}, {True})
        self.assertIn(False, {a[0] for a in answers})        # the control
        self.assertFalse(self.check("tsa", ["root", "short", "low"])[1])
        ca = self.put("cas.pem", b"".join(self.pem(c) for c in ("root", "short", "sub", "low")))
        with mock.patch.object(O, "PATHS", 2):               # the bound: no path, the first answer stands
            self.assertIsNone(O.anchors_above(self.p("tsa.crt"), ca, [], self.d, run))

    def test_a_refusal_is_never_dropped(self):
        for n in ("root", "twin"):
            self.cert(n, "r", "ca")
        self.cert("tsa", "t", "tsa", "root")
        rejected = self.do("x509", "-in", self.p("root.crt"), "-addreject", "timeStamping", "-trustout").stdout
        self.assertIn(b"BEGIN TRUSTED", rejected)
        damaged = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        for extra in (rejected, damaged, b" " + self.pem("root")):
            ca = self.put("cas.pem", self.pem("twin") + self.pem("root") + extra)
            self.assertIsNone(O.anchors_above(self.p("tsa.crt"), ca, [], self.d, run), extra[:40])
        ca = self.put("cas.pem", self.pem("twin") + self.pem("root"))                # the control: here there is a subset
        with open(O.anchors_above(self.p("tsa.crt"), ca, [], self.d, run), "rb") as f:
            self.assertEqual(f.read().split(), self.pem("root").split())
        self.assertIsNone(O.anchors_above(self.p("tsa.crt"), self.p("root.crt"), [], self.d, run))
        self.cert("sub", "s", "ca", "root")
        self.cert("low", "l", "tsa", "sub")
        ca = self.put("cas.pem", self.pem("root") + self.pem("sub"))
        self.assertIsNone(O.anchors_above(self.p("low.crt"), ca, [], self.d, run))    # all of them: nothing new to try
        self.assertIsNone(O.anchors_above(self.p("tsa.crt"), self.p("absent.pem"), [], self.d, run))

    def test_a_time_and_a_check_not_run(self):
        for n in ("root", "twin"):
            self.cert(n, "r", "ca")
        self.cert("tsa", "t", "tsa", "root")
        ca = self.put("cas.pem", self.pem("twin") + self.pem("root"))
        at = str(int((datetime.datetime.now() + datetime.timedelta(days=30)).timestamp()))
        self.assertIsNone(O.anchors_above(self.p("tsa.crt"), ca, ["-attime", at], self.d, run))      # expired by then

        def dead(args):
            raise O.NotRun("crashed", "x")
        with self.assertRaises(O.NotRun):
            O.anchors_above(self.p("tsa.crt"), ca, [], self.d, dead)

    def test_ts_verify_options_are_known_and_refuse_sha1(self):
        self.cert("root", "r", "ca")
        q, r = self.p("q.tsq"), self.p("r.tsr")
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            self.cert("tsa", "t", "tsa", "root", md)
            # openssl reads \ as an escape: the paths are written with /
            c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key")}
            self.put("serial", b"01\n")
            self.put("tsa.cnf", ("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                                 "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n"
                                 "ess_cert_id_alg = sha256\n"
                                 % (c["serial"], c["tsa.crt"], c["tsa.key"])).encode())
            self.do("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", q)
            self.do("ts", "-reply", "-queryfile", q, "-config", self.p("tsa.cnf"), "-section", "t1", "-out", r)
            got = run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", r, "-CAfile", self.p("root.crt")])
            self.assertEqual(got.returncode == 0, want, (md, got.stderr))

    def test_level_2_refuses_rsa_of_1024_bits(self):
        """rule 6 (0.8.0): CHAIN at level 2 refuses an RSA key of 1024 bits anywhere on the path, the anchor included; at
        level 1 (up to 0.7.0) it passed. The control: the same chains with 2048 bits"""
        for root, sub, tsa, want in (("rsa2048", "rsa2048", "rsa2048", True), ("p256", "rsa1024", "p256", False),
                                     ("rsa1024", "p256", "p256", False), ("p256", "p256", "rsa1024", False)):
            self.cert("root", "r", "ca", key=root)
            self.cert("sub", "s", "ca", "root", key=sub)
            self.cert("tsa", "t", "tsa", "sub", key=tsa)
            got = run(["verify", *O.CHAIN, "-CAfile", self.p("root.crt"), "-no-CApath", "-no-CAstore",
                       "-untrusted", self.p("sub.crt"), self.p("tsa.crt")])
            self.assertEqual(got.returncode == 0, want, (root, sub, tsa, got.stdout, got.stderr))
            got = run(["verify", "-auth_level", "1", "-propquery", "", "-CAfile", self.p("root.crt"), "-no-CApath",
                       "-no-CAstore", "-untrusted", self.p("sub.crt"), self.p("tsa.crt")])
            self.assertEqual(got.returncode, 0, (root, sub, tsa, got.stderr))      # level 1 took them all

    def reply(self, certs):
        """a reply of `ts -reply` signed by tsa.key, with the certificates of `certs` in the token"""
        q, r = self.p("q.tsq"), self.p("r.tsr")
        self.put("in_token.pem", b"".join(self.pem(c) for c in certs))
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key", "in_token.pem")}
        self.put("serial", b"01\n")
        self.put("tsa.cnf", ("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                             "certs = %s\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n"
                             "ess_cert_id_alg = sha256\n"
                             % (c["serial"], c["tsa.crt"], c["tsa.key"], c["in_token.pem"])).encode())
        self.do("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", q)
        self.do("ts", "-reply", "-queryfile", q, "-config", self.p("tsa.cnf"), "-section", "t1", "-out", r)
        with open(r, "rb") as f:
            return f.read()

    def test_rule_6_on_the_path_openssl_builds(self):
        """a work's check under rule 6: `ts -verify` with LOOSE on the token and the anchors with only the certificates
        whose key is admitted. secp256k1 passes level 2 (128 bits of security), so CHAIN alone takes it: the control. A
        certificate of a weak key that is off the path, in the token or among the anchors, changes nothing"""
        self.cert("far", "f", "ca", key="secp256k1")                 # off every path
        self.cert("old", "o", "ca", key="rsa1024")
        self.cert("other", "r", "ca", key="p256")                    # the name of the root, another key
        for root, sub, tsa, foreign, want, alone in (
                ("p256", "rsa2048", "p256", False, True, True), ("rsa2048", "p384", "p256", False, True, True),
                ("bp256", "bp384", "bp512", False, True, True), ("rsa2048", "rsa2048", "rsa2048", True, True, True),
                ("p256", "rsa1904", "p256", False, True, False),
                ("p256", "secp256k1", "p256", False, False, True), ("p256", "p256", "secp256k1", False, False, True),
                ("secp256k1", "p256", "p256", False, False, True), ("p256", "rsa1024", "p256", False, False, False),
                ("rsa1024", "p256", "p256", False, False, False), ("p256", "p256", "rsa1024", False, False, False),
                ("p256", "secp256k1", "p256", True, False, True), ("broken", "p256", "p256", False, False, False),
                ("broken", "p256", "p256", True, False, False)):
            self.cert("root", "r", "ca", key=root if root != "broken" else "p256")
            self.cert("sub", "s", "ca", "root", key=sub)
            self.cert("tsa", "t", "tsa", "sub", key=tsa)
            reply = self.reply(["sub", "tsa"] + (["far", "old"] if foreign else []))
            anchors = self.pem("other" if root == "broken" else "root")
            anchors += self.pem("far") + self.pem("old") if foreign else b""
            self.put("plain.tsr", reply)
            self.put("plain.pem", anchors)
            got = run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", self.p("plain.tsr"), "-CAfile",
                       self.p("plain.pem")])
            self.assertEqual(got.returncode == 0, alone, (root, sub, tsa, got.stderr))
            token, left = O.token_with_admitted_certificates(reply, at=AT)
            kept, out = O.admitted_certificates(anchors, at=AT)
            ok = bool(kept)
            if ok:
                self.put("kept.tsr", token)
                self.put("kept.pem", kept)
                got = run(["ts", "-verify", *O.LOOSE, "-digest", DIGEST, "-in", self.p("kept.tsr"), "-CAfile",
                           self.p("kept.pem")])
                ok = got.returncode == 0
            self.assertEqual(ok, want, (root, sub, tsa, foreign, left, out, got.stderr))
            if "rsa1024" in (root, sub, tsa):   # a proof of existence of 2019-09-30: kept, and taken under LOOSE
                old_token, old_left = O.token_with_admitted_certificates(reply, at="2019-09-30")
                old_kept, old_out = O.admitted_certificates(anchors, at="2019-09-30")
                self.assertEqual(old_left + old_out, [])
                self.put("kept.tsr", old_token)
                self.put("kept.pem", old_kept)
                for opts, rc in ((O.LOOSE, 0), (O.CHAIN, 1)):
                    got = run(["ts", "-verify", *opts, "-digest", DIGEST, "-in", self.p("kept.tsr"), "-CAfile",
                               self.p("kept.pem")])
                    self.assertEqual(got.returncode, rc, (root, sub, tsa, opts, got.stderr))
            if not ok and (left or out):     # the second run: weak_key, or the refusal stands
                got = run(["ts", "-verify", *O.LOOSE, "-digest", DIGEST, "-in", self.p("plain.tsr"), "-CAfile",
                           self.p("plain.pem")])
                self.assertEqual(got.returncode == 0, root != "broken", (root, sub, tsa, got.stderr))
            self.assertEqual(bool(left + out), foreign or "secp256k1" in (root, sub, tsa) or "rsa1024" in (root, sub, tsa))
            if foreign:
                self.assertEqual((left[-2:], out), (["weak_key"] * 2, ["weak_key"] * 2))    # they were there
        # a weak twin of the intermediate (its name, a secp256k1 key, signed by the root) first in the token
        self.cert("root", "r", "ca", key="p256")
        self.cert("twin", "s", "ca", "root", key="secp256k1")
        self.cert("sub", "s", "ca", "root", key="p256")
        self.cert("tsa", "t", "tsa", "sub", key="p256")
        token, left = O.token_with_admitted_certificates(self.reply(["twin", "sub", "tsa"]), at=AT)
        self.assertEqual(left, ["weak_key"])
        self.put("kept.tsr", token)
        got = run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", self.p("kept.tsr"), "-CAfile", self.p("root.crt")])
        self.assertEqual(got.returncode, 0, got.stderr)

    def test_rule_6_a_token_openssl_reads_whole(self):
        """token_read_whole: what token_with_admitted_certificates takes away is read by openssl all the same. The control,
        for each token: openssl verifies what was kept, so without this function the work would take it"""
        self.cert("root", "r", "ca", key="p256")
        self.cert("tsa", "t", "tsa", "root", key="p256")
        self.cert("old", "o", "ca", key="rsa1024")
        good = self.reply(["old"])
        self.assertEqual(O.token_with_admitted_certificates(good, at=AT)[1], ["weak_key"])
        self.assertIs(O.token_read_whole(good, self.d, run), True)
        items, tlv = O._der_items, O._tlv

        def more(extra):
            """`good` with `extra` after the certificates of its token"""
            status, token = items(items(good)[0][1])
            kind, content = items(token[1])
            sd = b"".join(tlv(t, v + (extra if t == 0xA0 else b"")) for t, v in items(items(content[1])[0][1]))
            return tlv(0x30, tlv(*status) + tlv(0x30, tlv(*kind) + tlv(0xA0, tlv(0x30, sd))))
        self.assertEqual(more(b""), good)
        old = base64.b64decode(b"".join(self.pem("old").split(b"-----")[2].split()))
        for extra, want in ((b"\x05\x00", False), (b"\x30\x00", False), (b"\x31" + old[1:], False),
                            (old[:-1] + b"\x00", True), (old + b"\x02\x01\x00", False),
                            (tlv(0xA4, b"\x05\x00"), False), (old, True),
                            (tlv(0xA2, b"\x05\x00"), True)):   # the last: an attribute certificate, RFC 5652 10.2.2
            reply = more(extra)
            kept, left = O.token_with_admitted_certificates(reply, at=AT)
            self.assertTrue(left, extra[:8])
            self.put("kept.tsr", kept)
            got = run(["ts", "-verify", *O.LOOSE, "-digest", DIGEST, "-in", self.p("kept.tsr"),
                       "-CAfile", self.p("root.crt")])
            self.assertEqual(got.returncode, 0, (extra[:8], got.stderr))
            self.assertIs(O.token_read_whole(reply, self.d, run), want, extra[:8])
        for bad in (b"", b"\x30\x00", good[:-1], good + b"\x00", tlv(0x30, tlv(0x30, b"\x02\x01\x02")), tlv(0x04, good),
                    tlv(0x30, tlv(0x30, b"\x02\x01\x00") + b"\x05\x00")):
            with self.assertRaises(ValueError, msg=bad[:8]):
                O.token_read_whole(bad, self.d, run)
        # rule 1: an exit status without the words on the input is no answer
        for err, want in ((b"Can't open \"x\" for reading, No such file or directory\n", None), (b"", None),
                          (b"Error reading SMIME Content Info\n", False)):
            def fake(args, err=err):
                return subprocess.CompletedProcess(args, 2, b"", err)
            if want is None:
                with self.assertRaises(O.NotRun) as c:
                    O.token_read_whole(good, self.d, fake)
                self.assertEqual(c.exception.reason, "no_answer")
            else:
                self.assertIs(O.token_read_whole(good, self.d, fake), want)

    def test_rule_6_reads_the_keys_openssl_writes(self):
        """path_key_problem on certificates made by openssl, read back as DER"""
        for key, want in (("rsa2048", None), ("p256", None), ("p384", None), ("bp256", None), ("bp384", None),
                          ("bp512", None), ("rsa1024", "weak_key"), ("secp256k1", "weak_key")):
            self.cert("root", "r", "ca", key=key)
            der = self.do("x509", "-in", self.p("root.crt"), "-outform", "DER").stdout
            got = O.path_key_problem([der], at=AT)
            self.assertEqual(got and got[0], want, key)
        for alg, want in (("ED25519", None), ("ED448", None)):
            self.do("genpkey", "-algorithm", alg, "-out", self.p("ed.key"))
            der = self.do("req", "-new", "-x509", "-config", self.p("ext.cnf"), "-key", self.p("ed.key"), "-subj", "/CN=e",
                          "-days", "2", "-outform", "DER").stdout
            self.assertEqual(O.path_key_problem([der], at=AT), want, alg)

    def test_rule_6_refuses_an_eddsa_anchor_anyone_signs_under(self):
        """0.9.0: a root of Ed25519 or Ed448 whose key is put, in its DER, to a point of small order, and a leaf "signed"
        by R of small order, S = 0, by one without the root's key. OpenSSL 3.0.22 takes both chains (2026-12-22): the
        nucleus refuses the root, whatever openssl answers; the real chain passes, an altered signature does not"""
        for alg, point, size in (("ED25519", bytes([1]) + bytes(31), 64), ("ED448", (1 << 455).to_bytes(57, "little"), 114)):
            self.do("genpkey", "-algorithm", alg, "-out", self.p("ed.key"))
            self.do("req", "-new", "-x509", "-config", self.p("ext.cnf"), "-extensions", "ca", "-key", self.p("ed.key"),
                    "-subj", "/CN=r", "-days", "2", "-out", self.p("root.crt"))
            self.do("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.p("tsa.key"))
            self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p("tsa.key"), "-subj", "/CN=t", "-out",
                    self.p("tsa.csr"))
            self.do("x509", "-req", "-in", self.p("tsa.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("ed.key"),
                    "-set_serial", "9", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "tsa", "-out",
                    self.p("tsa.crt"))
            root, leaf = (self.do("x509", "-in", self.p(n + ".crt"), "-outform", "DER").stdout for n in ("root", "tsa"))
            raw = self.do("pkey", "-in", self.p("ed.key"), "-pubout", "-outform", "DER").stdout[-len(point):]
            self.assertEqual(root.count(raw), 1)
            sig = point + bytes(size - len(point))
            forged_root, forged_leaf = root.replace(raw, point)[:-size] + sig, leaf[:-size] + sig

            def pem(der):
                return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"

            def verify(anchor, cert):
                self.put("a.pem", pem(anchor))
                self.put("l.pem", pem(cert))
                return run(["verify", *O.CHAIN, "-CAfile", self.p("a.pem"), "-no-CApath", "-no-CAstore",
                            self.p("l.pem")]).returncode
            self.assertEqual(verify(root, leaf), 0, alg)                                     # the real chain
            self.assertIsNone(O.path_key_problem([leaf, root], at=AT), alg)
            self.assertEqual(O.admitted_certificates(pem(root), at=AT), (pem(root), []), alg)
            self.assertNotEqual(verify(root, leaf[:-1] + bytes([leaf[-1] ^ 1])), 0, alg)     # an altered signature
            self.assertNotEqual(verify(root, forged_leaf), 0, alg)        # the forged signature under the real key
            sys.stderr.write("%s: the forged chain taken by openssl alone: %s ... "
                             % (alg, "yes" if verify(forged_root, forged_leaf) == 0 else "no"))
            got = O.path_key_problem([forged_leaf, forged_root], at=AT)
            self.assertEqual(got and got[0], "eddsa_point", alg)
            self.assertEqual(got[1], "certificate 1 of the path: its %s key is refused (small_order_key)"
                             % alg.replace("ED", "Ed"))
            self.assertEqual(O.admitted_certificates(pem(forged_root), at=AT), (b"", ["eddsa_point"]), alg)
            # the same root, its outer length not in the shortest form: openssl reads it, this reader does not
            self.assertIn(forged_root[1], (0x81, 0x82), alg)
            longer = bytes([0x30, forged_root[1] + 1, 0]) + forged_root[2:]
            sys.stderr.write("and with a length not in its shortest form: %s ... "
                             % ("yes" if verify(longer, forged_leaf) == 0 else "no"))
            self.assertEqual(O.path_key_problem([forged_leaf, longer], at=AT),
                             ("not_read", "certificate 1 of the path: its key is not read"), alg)
            self.assertEqual(O.admitted_certificates(pem(longer), at=AT), (b"", ["not_read"]), alg)

    def test_rule_6_refuses_an_rsa_anchor_anyone_signs_under(self):
        """0.9.0: a root of RSA whose key is put, in its DER, to a modulus anyone computes a private exponent for (a
        prime, a power of a prime, 3 times a prime, an even one) or to e = 1, and a leaf signed with that exponent.
        OpenSSL 3.0.22 takes the chain (2026-12-22; but for the even modulus): the nucleus refuses the root, whatever
        openssl answers; the real chain passes, an altered signature does not; real keys of 2048, 3072 and 4096 bits
        made by openssl are admitted"""
        for bits in (2048, 3072, 4096):
            self.do("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits, "-out", self.p("k.key"))
            der = self.do("req", "-new", "-x509", "-config", self.p("ext.cnf"), "-key", self.p("k.key"), "-subj", "/CN=k",
                          "-days", "2", "-outform", "DER").stdout
            self.assertIsNone(O.path_key_problem([der], at=AT), bits)
        self.do("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", self.p("root.key"))
        self.do("req", "-new", "-x509", "-config", self.p("ext.cnf"), "-extensions", "ca", "-key", self.p("root.key"),
                "-subj", "/CN=r", "-days", "2", "-out", self.p("root.crt"))
        self.cert("tsa", "t", "tsa", "root", key="p256")
        root, leaf = (self.do("x509", "-in", self.p(n + ".crt"), "-outform", "DER").stdout for n in ("root", "tsa"))
        spki = self.do("pkey", "-in", self.p("root.key"), "-pubout", "-outform", "DER").stdout
        real = O._der_items(O._der_items(spki)[0][1])
        self.assertEqual(root.count(real[1][1]), 1)

        def with_key(n, e):
            """the root, its key put to (n, e), each length written again"""
            cert = O._der_items(O._der_items(root)[0][1])
            tbs = O._der_items(cert[0][1])
            pos = 6 if tbs[0][0] == 0xA0 else 5
            tbs[pos] = (0x30, _tlv(*real[0]) + _tlv(0x03, b"\x00" + _tlv(0x30, _int(n) + _int(e))))
            return _tlv(0x30, _tlv(0x30, b"".join(_tlv(*x) for x in tbs)) + b"".join(_tlv(*x) for x in cert[1:]))

        def resign(cert, n, d):
            """cert signed sha256WithRSAEncryption (RFC 8017 8.2, EMSA-PKCS1-v1_5) with the exponent d mod n"""
            tbs = O._der_items(O._der_items(cert)[0][1])[0]
            k = (n.bit_length() + 7) // 8
            info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(_tlv(*tbs)).digest()
            em = b"\x00\x01" + b"\xff" * (k - 3 - len(info)) + b"\x00" + info
            sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
            return _tlv(0x30, _tlv(*tbs) + _tlv(0x30, _tlv(0x06, _oid_der("1.2.840.113549.1.1.11")) + NULL)
                        + _tlv(0x03, b"\x00" + sig))

        def pem(der):
            return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"

        def verify(anchor, cert):
            self.put("a.pem", pem(anchor))
            self.put("l.pem", pem(cert))
            return run(["verify", *O.CHAIN, "-CAfile", self.p("a.pem"), "-no-CApath", "-no-CAstore",
                        self.p("l.pem")]).returncode
        self.assertEqual(verify(root, leaf), 0)                                     # the real chain
        self.assertIsNone(O.path_key_problem([leaf, root], at=AT))
        self.assertNotEqual(verify(root, leaf[:-1] + bytes([leaf[-1] ^ 1])), 0)     # an altered signature
        n_real = int.from_bytes(O._der_items(O._der_items(real[1][1][1:])[0][1])[0][1], "big")
        e = 65537
        for name, n, ee, d, why in (
                ("a prime modulus", M3217, e, pow(e, -1, M3217 - 1), "modulus_not_composite"),
                ("the square of a prime", M1279 ** 2, e, pow(e, -1, M1279 * (M1279 - 1)), "modulus_power"),
                ("3 times a prime", 3 * M3217, e, pow(e, -1, 2 * (M3217 - 1)), "modulus_small_factor"),
                ("2 times a prime", 2 * M3217, e, pow(e, -1, M3217 - 1), "modulus_even"),
                ("e = 1", n_real, 1, 1, "exponent_one")):
            forged_root, forged_leaf = with_key(n, ee), resign(leaf, n, d)
            sys.stderr.write("%s: openssl alone takes it: %s ... "
                             % (name, "yes" if verify(forged_root, forged_leaf) == 0 else "no"))
            self.assertEqual(O.path_key_problem([forged_leaf, forged_root], at=AT),
                             ("rsa_key", "certificate 1 of the path: its RSA key is refused (%s)" % why), name)
            self.assertEqual(O.admitted_certificates(pem(forged_root), at=AT), (b"", ["rsa_key"]), name)
        self.assertEqual(verify(root, resign(leaf, n_real, 3)), 2)   # the control: a signature by another exponent

    def test_a_token_signed_over_sha1_passes_chain_and_is_refused_by_rule_5(self):
        self.cert("root", "r", "ca")
        self.cert("tsa", "t", "tsa", "root")
        q = self.p("q.tsq")
        self.do("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", q)
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key")}
        for md, why in (("sha256", None), ("sha1", "the token's signature is made over SHA-1 (SignerInfo digestAlgorithm)")):
            self.put("serial", b"01\n")
            self.put("tsa.cnf", ("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                                 "signer_digest = %s\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n"
                                 "ess_cert_id_alg = sha256\n" % (c["serial"], c["tsa.crt"], c["tsa.key"], md)).encode())
            r = self.p("r_%s.tsr" % md)
            self.do("ts", "-reply", "-queryfile", q, "-config", self.p("tsa.cnf"), "-section", "t1", "-out", r)
            got = run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", r, "-CAfile", self.p("root.crt")])
            self.assertEqual(got.returncode, 0, (md, got.stderr))      # CHAIN alone takes both
            with open(r, "rb") as f:
                reply = f.read()
            # on 2026-12-17 OpenSSL 4.1.0 (Windows runners) and the openssl of the macOS runners gave a token not
            # signed over SHA-1 when asked: there SHA-1 is written in the name of the digest, so the refusal is
            # asserted on every openssl, and the positive control below only where openssl did sign over SHA-1
            signed_sha1 = md == "sha1" and O.weak_token_signature(reply, at=AT) is not None
            if md == "sha1":
                # which case ran is written in the log; where NUCLEO_REQUIRE_SHA1_TOKEN is set (the Linux runners of
                # the CI) a token not signed over SHA-1 is a failure, so the positive controls cannot be lost unseen
                sys.stderr.write("rule 5: token of ts -reply signed over SHA-1: %s ... " % ("yes" if signed_sha1 else "no"))
                self.assertTrue(signed_sha1 or not os.environ.get("NUCLEO_REQUIRE_SHA1_TOKEN"),
                                "openssl did not sign the token over SHA-1")
            if md == "sha1" and not signed_sha1:
                reply = _with_digest_oid(reply, "2b0e03021a")
            self.assertEqual(O.weak_token_signature(reply, at=AT), why, md)
            if md == "sha1":
                # the same token with sha1WithRSAEncryption written where the digest is named (the SignerInfo and
                # digestAlgorithms, which no signature covers): openssl verifies it as SHA-1. None on f01c9a1
                alias, a = _with_digest_oid(reply, "2a864886f70d010105"), self.p("alias.tsr")
                self.put("alias.tsr", alias)
                self.put("alias.der", _tlv(0x30, O._der_items(O._der_items(alias)[0][1])[1][1]))   # the token
                # positive control: openssl takes the signature; OpenSSL 4.1.0 (Windows runners, 2026-12-17, measured
                # in omega-evidence on a token of cms -sign -md sha1) does not fetch the alias as a digest ("unsupported
                # ... Algorithm (sha1WithRSAEncryption"), and there the alias passes nothing. "unsupported" alone is
                # also in other refusals ("unsupported content type" for a token that is not read)
                took = None
                if signed_sha1:
                    got = run(["cms", "-verify", "-noverify", "-inform", "DER", "-in", self.p("alias.der"), "-binary",
                               "-out", self.p("alias.out")])
                    took = got.returncode == 0
                    self.assertTrue(took or (b"unsupported" in got.stderr and b"(sha1WithRSAEncryption" in got.stderr),
                                    got.stderr)
                    sys.stderr.write("alias taken by openssl: %s ... " % ("yes" if took else "no, unsupported"))
                self.assertEqual(O.weak_token_signature(alias, at=AT),
                                 "the token's signature is made over the algorithm 1.2.840.113549.1.1.5 "
                                 "(SignerInfo digestAlgorithm)")
                if took:
                    got = run(["ts", "-verify", *O.CHAIN, "-digest", DIGEST, "-in", a, "-CAfile", self.p("root.crt")])
                    self.assertEqual(got.returncode, 0, got.stderr)    # CHAIN alone takes this one too


def _tlv(tag, v):
    n = len(v)
    if n < 0x80:
        return bytes([tag, n]) + v
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + v


def _reply(oid_hex, sid_tag=0x30, sis=1, si_tag=0x30, content_tag=0xA0, token_tag=0x30, sd_tag=0x30, sis_tag=0x31):
    alg = _tlv(0x30, _tlv(0x06, bytes.fromhex(oid_hex)) + _tlv(0x05, b""))
    si = _tlv(si_tag, _tlv(0x02, b"\x01") + _tlv(sid_tag, b"\x01") + alg)
    sd = _tlv(sd_tag, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(sis_tag, si * sis))
    content = _tlv(0x06, bytes.fromhex("2a864886f70d010702")) + _tlv(content_tag, sd)
    return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(token_tag, content))


def _with_digest_oid(reply, oid_hex):
    """`reply` with `oid_hex` as the digest of its first SignerInfo and of digestAlgorithms; nothing else changes"""
    def cat(els):
        return b"".join(_tlv(t, v) for t, v in els)
    kids = O._der_items(O._der_items(reply)[0][1])
    ci = O._der_items(kids[1][1])
    sd = O._der_items(O._der_items(ci[1][1])[0][1])
    si = O._der_items(O._der_items(sd[-1][1])[0][1])
    alg = _tlv(0x06, bytes.fromhex(oid_hex)) + cat(O._der_items(si[2][1])[1:])
    si[2], sd[1] = (0x30, alg), (0x31, _tlv(0x30, alg))
    sd[-1] = (0x31, _tlv(0x30, cat(si)))
    return _tlv(0x30, cat(kids[:1]) + _tlv(0x30, cat(ci[:1]) + _tlv(0xA0, _tlv(0x30, cat(sd)))))


class TokenSignature(unittest.TestCase):
    OIDS = {"MD2": "2a864886f70d0202", "MD4": "2a864886f70d0204", "MD5": "2a864886f70d0205", "SHA-1": "2b0e03021a",
            "SHA-256": "608648016503040201"}

    def test_each_digest_and_both_sid_forms(self):
        for name, oid in self.OIDS.items():
            for sid in (0x30, 0x80):
                why = O.weak_token_signature(_reply(oid, sid), at=AT)
                if name == "SHA-256":
                    self.assertIsNone(why)
                else:
                    self.assertEqual(why, "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name)
        self.assertEqual(O.WEAK_DIGESTS["1.3.14.3.2.26"], "SHA-1")

    def test_the_list_of_digests_is_closed(self):
        """SHA-2 and SHA-3 pass; any other identifier is a reason, by its number. On f01c9a1 each of the seven gave
        None, and openssl reads the first three as SHA-1, MD5 and MD4"""
        for n in (1, 2, 3, 4, 6, 8, 9, 10):   # 0.8.0: SHA-512/224 (5) and SHA3-224 (7) on no day, below
            for sid in (0x30, 0x80):
                self.assertIsNone(O.weak_token_signature(_reply("60864801650304020%x" % n, sid), at=AT), n)
        self.assertEqual(len(O.SIGNER_DIGESTS), 10)
        self.assertEqual(O.SIGNER_DIGESTS, {   # 0.8.0: each with the name and bits of registry.KEY_SIZES
            "2.16.840.1.101.3.4.2.1": ("SHA-256", 256), "2.16.840.1.101.3.4.2.2": ("SHA-384", 384),
            "2.16.840.1.101.3.4.2.3": ("SHA-512", 512), "2.16.840.1.101.3.4.2.4": ("SHA-224", 224),
            "2.16.840.1.101.3.4.2.5": ("SHA-512/224", 224), "2.16.840.1.101.3.4.2.6": ("SHA-512/256", 256),
            "2.16.840.1.101.3.4.2.7": ("SHA3-224", 224), "2.16.840.1.101.3.4.2.8": ("SHA3-256", 256),
            "2.16.840.1.101.3.4.2.9": ("SHA3-384", 384), "2.16.840.1.101.3.4.2.10": ("SHA3-512", 512)})
        for dotted, oid in (("1.2.840.113549.1.1.5", "2a864886f70d010105"), ("1.2.840.113549.1.1.4", "2a864886f70d010104"),
                            ("1.2.840.113549.1.1.3", "2a864886f70d010103"), ("1.3.36.3.2.1", "2b24030201"),
                            ("1.2.840.10045.4.1", "2a8648ce3d0401"), ("2.16.840.1.101.3.4.2.11", "60864801650304020b"),
                            ("2.16.840.1.101.3.4.2.0", "608648016503040200")):
            for sid in (0x30, 0x80):
                self.assertEqual(O.weak_token_signature(_reply(oid, sid), at=AT),
                                 "the token's signature is made over the algorithm %s (SignerInfo digestAlgorithm)" % dotted)

    def test_the_digests_of_224_bits_have_a_day(self):
        """0.8.0: SHA-224 before 2029-01-01 (ETSI TS 119 312 V2.1.1 Table 1 L[2028], EU DSS 6.5.2), SHA-512/224 and
        SHA3-224 on no day (not in that Table 1; DSS refuses them), the other seven on every day. On ddeb7c1 the three
        gave None on every day, and `at` was not taken"""
        for n, name in ((5, "SHA-512/224"), (7, "SHA3-224")):
            for sid in (0x30, 0x80):
                for at in ("1970-01-01", "2026-12-21", "2028-12-31", "9999-12-31"):
                    self.assertEqual(O.weak_token_signature(_reply("60864801650304020%x" % n, sid), at=at),
                                     "the token's signature is made over %s (SignerInfo digestAlgorithm), admitted "
                                     "on no day" % name, (name, at))
        for n, name in ((4, "SHA-224"),):
            oid = "60864801650304020%x" % n
            for sid in (0x30, 0x80):
                for at in ("1970-01-01", "2026-12-21", "2028-12-31"):
                    self.assertIsNone(O.weak_token_signature(_reply(oid, sid), at=at), (name, at))
                for at in ("2029-01-01", "2029-01-02", "9999-12-31"):
                    self.assertEqual(O.weak_token_signature(_reply(oid, sid), at=at),
                                     "the token's signature is made over %s (SignerInfo digestAlgorithm), admitted "
                                     "before 2029-01-01" % name, (name, at))
        for n in (1, 2, 3, 6, 8, 9, 10):   # the control: SHA-256 and the others, on every day
            for at in ("1970-01-01", "2029-01-01", "9999-12-31"):
                self.assertIsNone(O.weak_token_signature(_reply("60864801650304020%x" % n), at=at), (n, at))
        for oid, (name, bits) in O.SIGNER_DIGESTS.items():   # every identifier has its day in the registry
            self.assertEqual(O.weak_token_signature(_reply("60864801650304020%x" % int(oid.split(".")[-1])),
                                                    at="9999-12-31") is None, O.key_size_until(name, bits) is None, oid)
        # a weak digest after a dated one, and the other way round: the first reason is given
        si = lambda h: _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x80, b"\x01") + _tlv(0x30, _tlv(0x06, bytes.fromhex(h))))  # noqa: E731
        for first, second, want in (("608648016503040204", self.OIDS["MD5"], "SHA-224"),
                                    (self.OIDS["MD5"], "608648016503040204", "MD5")):
            sd = _tlv(0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0x31, si(first) + si(second)))
            both = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, sd)))
            self.assertIn(want, O.weak_token_signature(both, at="2029-01-01"))
            self.assertIn("MD5", O.weak_token_signature(both, at="2028-12-31"))

    def test_the_day_is_a_day(self):
        """`at` as in rule 6: a day "YYYY-MM-DD" of the calendar from 1970, given by name; checked before the reply"""
        good = _reply(self.OIDS["SHA-256"])
        for at in ("2029-1-01", "2029-02-30", "1969-12-31", "2029-01-01T00:00:00", " 2029-01-01", "", "29-01-01"):
            with self.assertRaises(ValueError, msg=at):
                O.weak_token_signature(good, at=at)
            with self.assertRaises(ValueError, msg=at):
                O.weak_token_signature(b"", at=at)
        for at in (None, 20290101, b"2029-01-01"):
            with self.assertRaises(TypeError, msg=repr(at)):
                O.weak_token_signature(good, at=at)
        with self.assertRaises(TypeError):
            O.weak_token_signature(good)   # the day is never assumed
        with self.assertRaises(TypeError):
            O.weak_token_signature(good, "2026-12-21")   # by name only

    def test_every_signer_info_is_read(self):
        good, weak = _reply(self.OIDS["SHA-256"]), _reply(self.OIDS["MD5"])
        alg = lambda h: _tlv(0x30, _tlv(0x06, bytes.fromhex(h)) + _tlv(0x05, b""))  # noqa: E731
        si = lambda h: _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x80, b"\x01") + alg(h))  # noqa: E731
        sis = si(self.OIDS["SHA-256"]) + si(self.OIDS["MD5"])
        sd = _tlv(0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0x31, sis))
        both = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, sd)))
        sd = _tlv(0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") +
                  _tlv(0x31, si(self.OIDS["MD5"]) + si(self.OIDS["SHA-256"])))                # the weak one first
        first = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, sd)))
        self.assertIn("MD5", O.weak_token_signature(first, at=AT))
        self.assertIsNone(O.weak_token_signature(good, at=AT))
        self.assertIn("MD5", O.weak_token_signature(weak, at=AT))
        self.assertIn("MD5", O.weak_token_signature(both, at=AT))

    def test_what_is_not_read_is_a_reason(self):
        status = _tlv(0x30, _tlv(0x02, b"\x00"))

        def resp(si_set):
            return _tlv(0x30, status + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, _tlv(0x31, si_set)))))
        good = _reply(self.OIDS["SHA-256"])
        body = O._der_items(good)[0][1]
        self.assertEqual(_tlv(0x30, body), good)
        for bad in (_reply(self.OIDS["SHA-256"], sis=0),                       # no SignerInfo
                    _reply(self.OIDS["SHA-256"], si_tag=0x31),                   # a SignerInfo that is a SET
                    _reply(self.OIDS["SHA-256"], content_tag=0xA1),              # the content under another tag
                    _reply(self.OIDS["SHA-256"], token_tag=0x31),                # the token under another tag
                    _reply(self.OIDS["SHA-256"], sd_tag=0x31),                   # SignedData that is a SET
                    _reply(self.OIDS["SHA-256"], sis_tag=0x30),                  # signerInfos that is a SEQUENCE
                    _tlv(0x31, body),                                            # the reply under another tag
                    good + good,                                                # two replies
                    _tlv(0x30, body + _tlv(0x05, b"")),                          # a third element
                    _tlv(0x30, b""),                                             # no status
                    good + b"\x00",                                             # a byte after the reply
                    good[:-1],                                                  # cut
                    b"\x30\x80" + good[2:] + b"\x00\x00",                      # indefinite length (BER)
                    b"\x30\x81" + good[1:],                                      # a long form for a short length
                    b"\x30\x82\x00" + good[1:],                                  # a length with a leading zero byte
                    b"\x30" + bytes([good[1] + 1]) + good[2:],                    # a length past the end
                    _tlv(0x30, status + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0x04, b""))),   # content not [0]
                    resp(_tlv(0x30, _tlv(0x02, b"\x01"))),                       # no digestAlgorithm
                    resp(_tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x80, b"\x01") + _tlv(0x30, _tlv(0x04, b"")))),
                    resp(_tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x80, b"\x01") + _tlv(0x30, _tlv(0x06, b"\x80\x01")))),
                    resp(_tlv(0x04, b"x")),                                     # SignerInfo not a SEQUENCE
                    b"", b"\x30", b"\x1f\x00"):
            self.assertIsNotNone(O.weak_token_signature(bad, at=AT), bad.hex())

    def test_der_lengths_in_their_shortest_form_only(self):
        self.assertEqual(O._der_items(b"\x04\x81\x80" + b"x" * 128), [(4, b"x" * 128)])
        for bad in (b"\x04\x82\x00\x80" + b"x" * 128, b"\x04\x81\x7f" + b"x" * 127, b"\x04\x80", b"\x04\x85" + b"\x01" * 5,
                    b"\x04\x81", b"\x04\x82\x01", b"\x1f\x00", b"\x3f\x81\x01\x00", b"\x04"):
            with self.assertRaises(ValueError, msg=bad[:6].hex()):
                O._der_items(bad)

    def test_an_object_identifier_in_its_shortest_form_only(self):
        self.assertEqual(O._oid(bytes.fromhex("608648016503040201")), "2.16.840.1.101.3.4.2.1")
        self.assertEqual(O._oid(bytes.fromhex("883703")), "2.999.3")
        self.assertEqual(O._oid(bytes.fromhex("2b0e03021a")), "1.3.14.3.2.26")
        # empty, cut, an arc with a leading 0x80 (SHA-256 so written)
        for bad in ("", "2a86", "60864801650304028001", "8001"):
            with self.assertRaises(ValueError, msg=bad):
                O._oid(bytes.fromhex(bad))
            self.assertEqual(O.weak_token_signature(_reply(bad), at=AT), "the token's SignerInfo is not read", bad)
        for cut in (b"\x30\x81", b"\x30\x82\x01", b"\x30\x03\x30\x81"):
            self.assertIsNotNone(O.weak_token_signature(cut, at=AT), cut.hex())

    def test_what_a_reader_keeps_is_bounded(self):
        """0.10.0, rule 8: 65536 elements at one level and 128 octets of an identifier are read, one more is not; the
        memory of a large token stays under a bound. On 0.9.1 a token of 1 MiB of elements of 2 octets took 37 MiB and
        one of 16 MiB 595 MiB; an identifier of one arc took a time growing with its square, 2.8 s at 128 KiB"""
        self.assertEqual((O.DER_ITEMS, O.OID_OCTETS), (65536, 128))
        self.assertEqual(len(O._der_items(b"\x05\x00" * 65536)), 65536)
        with self.assertRaises(ValueError):
            O._der_items(b"\x05\x00" * 65537)
        self.assertEqual(O._oid(b"\x2a" + b"\x01" * 127), "1.2" + ".1" * 127)
        for long in (b"\x2a" + b"\x01" * 128, b"\xff" * 128 + b"\x01"):
            with self.assertRaises(ValueError):
                O._oid(long)
        self.assertEqual(O._oid(b"\xff" * 127 + b"\x01"), "2.%d" % (int("1" * 889, 2) * 128 + 1 - 80))
        good = "608648016503040201"
        self.assertIn("the algorithm 1.2.1.1", O.weak_token_signature(_reply("2a" + "01" * 127), at=AT))
        self.assertEqual(O.weak_token_signature(_reply("2a" + "01" * 128), at=AT), "the token's SignerInfo is not read")

        def si(more):
            alg = _tlv(0x30, _tlv(0x06, bytes.fromhex(good)) + more)
            return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x80, b"\x01") + alg + more)

        def token(sis, certs=b""):
            sd = _tlv(0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0xA0, certs) + _tlv(0x31, sis))
            return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, sd)))
        self.assertIsNone(O.weak_token_signature(token(si(b"\x05\x00" * 65533)), at=AT))
        self.assertEqual(O.weak_token_signature(token(si(b"\x05\x00" * 65534)), at=AT), "the token's SignerInfo is not read")
        self.assertIsNone(O.token_with_admitted_certificates(token(si(b""), b"\x05\x00" * 65537), at=AT))
        self.assertEqual(O.token_with_admitted_certificates(token(si(b""), b"\x05\x00" * 65536), at=AT)[1],
                         ["not_read"] * 65536)
        oid_key = _cert_der(_spki("1.2.3", b"\x01"))
        self.assertEqual(O.path_key_problem([oid_key], at=AT)[0], "weak_key")
        huge = _cert_der(_tlv(0x30, _tlv(0x30, _tlv(0x06, b"\x2a" * 129)) + _tlv(0x03, b"\x00\x01")))
        self.assertEqual(O.path_key_problem([huge], at=AT)[0], "not_read")
        for name, reply in (("elements", token(si(b"\x05\x00" * (1 << 20)))), ("identifier", _reply("2a" * (1 << 21))),
                            ("one arc", _reply("ff" * (1 << 21) + "01")),
                            ("certificates", token(si(b""), b"\x05\x00" * (1 << 20)))):
            for f in (O.weak_token_signature, O.token_with_admitted_certificates):
                tracemalloc.start()
                try:
                    f(reply, at=AT)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 10 * len(reply), (name, f.__name__))   # each about 2 MiB: 35 times and more on 0.9.1

    def test_a_rejection_without_a_token_is_left_to_its_status(self):
        self.assertIsNone(O.weak_token_signature(_tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x02"))), at=AT))


def _oid_der(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = b""
    for a in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [a & 0x7F]
        while a > 0x7F:
            a >>= 7
            chunk.append(0x80 | (a & 0x7F))
        out += bytes(reversed(chunk))
    return out


def _int(v):
    return _tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def _spki(oid, key, params=b"", unused=b"\x00"):
    return _tlv(0x30, _tlv(0x30, _tlv(0x06, _oid_der(oid)) + params) + _tlv(0x03, unused + key))


def _rsa_n(bits):
    """757 times the first odd m over 2^(bits - 1) / 757 without a factor under 757: a modulus of `bits` bits that
    passes SP 800-89 5.3.3 (0.9.0); only its size is real"""
    m = ((1 << (bits - 1)) // 757 + 1) | 1
    while any(m % q == 0 for q in range(3, 757, 2)):
        m += 2
    return 757 * m


def _rsa_key(bits, e=65537, n=None):
    return _tlv(0x30, _int(_rsa_n(bits) if n is None else n) + _int(e))


def _probable_prime(n, rng):
    """an oracle apart from nucleo/openssl.py: Miller-Rabin with 24 random bases"""
    if n < 4:
        return n in (2, 3)
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(24):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, rng):
    while True:
        n = rng.getrandbits(bits) | 1 << (bits - 1) | 1
        if all(n % q for q in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and _probable_prime(n, rng):
            return n


M3217, M2203, M1279, M127 = 2 ** 3217 - 1, 2 ** 2203 - 1, 2 ** 1279 - 1, 2 ** 127 - 1   # Mersenne primes


def _cert_der(spki, version=True):
    """a certificate as rule 6 reads it: only its key is real"""
    name = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x03") + _tlv(0x0C, b"x"))))
    tbs = ((_tlv(0xA0, _tlv(0x02, b"\x02")) if version else b"") + _tlv(0x02, b"\x01") + _tlv(0x30, _tlv(0x06, b"\x2a"))
           + name + _tlv(0x30, b"") + name + spki)
    return _tlv(0x30, _tlv(0x30, tbs) + _tlv(0x30, _tlv(0x06, b"\x2a")) + _tlv(0x03, b"\x00"))


NULL = _tlv(0x05, b"")
EC = "1.2.840.10045.2.1"
# rule 6, 0.9.0: EdDSA keys that are points of the subgroup of order L, and keys that are not. Ed25519 from
# tests/test_ed25519_order.py's points; Ed448 written here as octets (RFC 8032 7.4, the key of "Blank"; the points of
# order 1, 2 and 4, (0, 1), (0, -1), (1, 0), (-1, 0); that key plus each of the last three, checked in test_ed448_order.py)
_B = eo.decode((4 * pow(5, eo.p - 2, eo.p) % eo.p).to_bytes(32, "little"))
ED25519_GOOD = eo.encode(eo.scalar_mul(123456789, _B))
_P448 = 2 ** 448 - 2 ** 224 - 1
ED448_GOOD = bytes.fromhex("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f"
                           "6cd1fa1abeafe8256180")
ED_REFUSED = {"Ed25519 neutral": bytes([1]) + bytes(31), "Ed25519 of order 2": (eo.p - 1).to_bytes(32, "little"),
              "Ed25519 of order 8": bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
              "Ed25519 y = p": eo.p.to_bytes(32, "little"), "Ed25519 x = 0, sign bit": bytes([1]) + bytes(30) + b"\x80",
              "Ed25519 not on the curve": b"\x02" + bytes(31), "Ed25519 0x01 * 32": b"\x01" * 32,
              "Ed448 neutral": (1).to_bytes(57, "little"), "Ed448 of order 2": (_P448 - 1).to_bytes(57, "little"),
              "Ed448 (1, 0)": (1 << 455).to_bytes(57, "little"), "Ed448 (-1, 0)": bytes(57),
              "Ed448 y = p + 1": (_P448 + 1).to_bytes(57, "little"),
              "Ed448 x = 0, sign bit": (1 | 1 << 455).to_bytes(57, "little"),
              "Ed448 a bit of 448 to 454": (1 << 448).to_bytes(57, "little"), "Ed448 0x01 * 57": b"\x01" * 57}
_T = eo.decode(ED_REFUSED["Ed25519 of order 8"])
for _i in range(1, 8):
    ED_REFUSED["Ed25519 of mixed order %d" % _i] = eo.encode(eo.add(eo.decode(ED25519_GOOD), eo.scalar_mul(_i, _T)))
for _h in """
78dd7d85f166050e43f9ff0d918d50f4fe8b937572b131b8bb593b6e35c9c8d73d2f7be150f0ff4f66cb0bb83271030c7771027ffa82d04f80
a028bb64a64b9e02d31878139e952b95e25ecbdb7a58f1e075f158a27e169887120edb8964b938f9e42987c20e1af0932e05e5415017da9e00
8722827a0e99faf1bc0600f26e72af0b01746c8a8d4ece4744a6c491c9363728c2d0841eaf0f00b09934f447cd8efcf3888efd80057d2fb000""".split():
    ED_REFUSED["Ed448 of mixed order " + _h[:6]] = bytes.fromhex(_h)


def _ed_spki(key):
    return _spki("1.3.101.112" if len(key) == 32 else "1.3.101.113", key)


def _ec(curve, size, form=4):
    return _spki(EC, bytes([form]) + b"\x01" * (size * (2 if form == 4 else 1)), _tlv(0x06, _oid_der(curve)))


class PathKeys(unittest.TestCase):
    """rule 6 (0.8.0): the keys a path may hold, read from the certificate's DER"""
    GOOD = {"RSA 2048": _spki("1.2.840.113549.1.1.1", _rsa_key(2048), NULL),
            "RSA 4096, e = 2^255 + 1": _spki("1.2.840.113549.1.1.1", _rsa_key(4096, 2 ** 255 + 1), NULL),
            "RSA-PSS 2048": _spki("1.2.840.113549.1.1.10", _rsa_key(2048)),
            "RSA-PSS 2048 with parameters": _spki("1.2.840.113549.1.1.10", _rsa_key(2048), _tlv(0x30, b"")),
            "Ed25519": _spki("1.3.101.112", ED25519_GOOD), "Ed448": _spki("1.3.101.113", ED448_GOOD),
            "ML-DSA-44": _spki("2.16.840.1.101.3.4.3.17", b"\x01" * 1312),
            "ML-DSA-65": _spki("2.16.840.1.101.3.4.3.18", b"\x01" * 1952),
            "ML-DSA-87": _spki("2.16.840.1.101.3.4.3.19", b"\x01" * 2592)}
    for _o, _n in (("1.2.840.10045.3.1.7", 32), ("1.3.132.0.34", 48), ("1.3.132.0.35", 66), ("1.3.36.3.3.2.8.1.1.7", 32),
                   ("1.3.36.3.3.2.8.1.1.11", 48), ("1.3.36.3.3.2.8.1.1.13", 64)):
        GOOD[_o] = _ec(_o, _n)
        GOOD[_o + " compressed"] = _ec(_o, _n, 2)
        GOOD[_o + " compressed odd"] = _ec(_o, _n, 3)
    for _a, _n in ((22, 48), (23, 48), (24, 64), (25, 64), (28, 48), (29, 48), (30, 64), (31, 64)):
        GOOD["SLH-DSA .%d" % _a] = _spki("2.16.840.1.101.3.4.3.%d" % _a, b"\x01" * _n)
    WEAK = {"RSA 1024": _spki("1.2.840.113549.1.1.1", _rsa_key(1024), NULL),
            "RSA 1899": _spki("1.2.840.113549.1.1.1", _rsa_key(1899), NULL),
            "RSA e = 3": _spki("1.2.840.113549.1.1.1", _rsa_key(2048, 3), NULL),
            "RSA e = 65535": _spki("1.2.840.113549.1.1.1", _rsa_key(2048, 65535), NULL),
            "RSA e = 2^256 + 1": _spki("1.2.840.113549.1.1.1", _rsa_key(2048, 2 ** 256 + 1), NULL),
            "RSA without NULL": _spki("1.2.840.113549.1.1.1", _rsa_key(2048)),
            "RSA with a SEQUENCE": _spki("1.2.840.113549.1.1.1", _rsa_key(2048), _tlv(0x30, b"")),
            "RSA-PSS with NULL": _spki("1.2.840.113549.1.1.10", _rsa_key(2048), NULL),
            "RSA-PSS with two": _spki("1.2.840.113549.1.1.10", _rsa_key(2048), _tlv(0x30, b"") * 2),
            "RSA-PSS 1024": _spki("1.2.840.113549.1.1.10", _rsa_key(1024)),
            "RSA-PSS 1899": _spki("1.2.840.113549.1.1.10", _rsa_key(1899)),
            "RSA negative exponent": _spki("1.2.840.113549.1.1.1", _tlv(0x30, _int(_rsa_n(2048))
                                                                       + _tlv(0x02, b"\x81\x00\x01")), NULL),
            "RSA negative modulus": _spki("1.2.840.113549.1.1.1", _tlv(0x30, _tlv(0x02, _rsa_n(2048).to_bytes(256, "big"))
                                                                      + _int(65537)), NULL),
            "secp256k1": _ec("1.3.132.0.10", 32), "P-224": _ec("1.3.132.0.33", 28),
            "FRP256v1": _ec("1.2.250.1.223.101.256.1", 32), "brainpoolP256t1": _ec("1.3.36.3.3.2.8.1.1.8", 32),
            "brainpoolP224r1": _ec("1.3.36.3.3.2.8.1.1.5", 28),
            "EC explicit parameters": _spki(EC, b"\x04" + b"\x01" * 64, _tlv(0x30, _int(1))),
            "EC no parameters": _spki(EC, b"\x04" + b"\x01" * 64),
            "EC no parameters, a point of one byte": _spki(EC, b"\x04"),     # no curve, no size: not a size of 0
            "EC explicit parameters, a point of one byte": _spki(EC, b"\x02", _tlv(0x30, _int(1))),
            "EC two parameters": _spki(EC, b"\x04" + b"\x01" * 64, _tlv(0x06, _oid_der("1.2.840.10045.3.1.7")) * 2),
            "P-256 point of P-384": _spki(EC, b"\x04" + b"\x01" * 96, _tlv(0x06, _oid_der("1.2.840.10045.3.1.7"))),
            "P-256 point cut": _spki(EC, b"\x04" + b"\x01" * 63, _tlv(0x06, _oid_der("1.2.840.10045.3.1.7"))),
            "P-256 hybrid form 6": _ec("1.2.840.10045.3.1.7", 32, 6),
            "P-256 compressed form 4": _spki(EC, b"\x04" + b"\x01" * 32, _tlv(0x06, _oid_der("1.2.840.10045.3.1.7"))),
            "P-256 empty point": _spki(EC, b"", _tlv(0x06, _oid_der("1.2.840.10045.3.1.7"))),
            "Ed25519 of 31 bytes": _spki("1.3.101.112", b"\x01" * 31),
            "Ed25519 of 33 bytes": _spki("1.3.101.112", ED25519_GOOD + b"\x00"),   # one octet more than its size
            "Ed448 of 58 bytes": _spki("1.3.101.113", ED448_GOOD + b"\x00"),
            "ML-DSA-44 of 1313 bytes": _spki("2.16.840.1.101.3.4.3.17", b"\x01" * 1313),
            "SLH-DSA-SHA2-192s of 49 bytes": _spki("2.16.840.1.101.3.4.3.22", b"\x01" * 49),
            "Ed25519 with NULL": _spki("1.3.101.112", b"\x01" * 32, NULL),
            "X25519": _spki("1.3.101.110", b"\x01" * 32),
            "ML-DSA-65 of ML-DSA-44's length": _spki("2.16.840.1.101.3.4.3.18", b"\x01" * 1312),
            "HashML-DSA-44": _spki("2.16.840.1.101.3.4.3.32", b"\x01" * 1312),
            "SLH-DSA-SHA2-128s": _spki("2.16.840.1.101.3.4.3.20", b"\x01" * 32),
            "SLH-DSA-SHAKE-128f": _spki("2.16.840.1.101.3.4.3.27", b"\x01" * 32),
            "HashSLH-DSA-SHA2-192s": _spki("2.16.840.1.101.3.4.3.37", b"\x01" * 48),
            "DSA": _spki("1.2.840.10040.4.1", _int(5), _tlv(0x30, _int(7) + _int(3) + _int(2))),
            "an unknown algorithm": _spki("1.2.3.4", b"\x01" * 32)}
    NOT_READ = {"bits left unused": _spki("1.3.101.112", b"\x01" * 32, unused=b"\x01"),
                "RSA key not a SEQUENCE": _spki("1.2.840.113549.1.1.1", _int(5) + _int(3), NULL),
                "RSA of three INTEGERs": _spki("1.2.840.113549.1.1.1", _tlv(0x30, _int(5) * 3), NULL),
                "RSA of an empty INTEGER": _spki("1.2.840.113549.1.1.1", _tlv(0x30, _tlv(0x02, b"") + _int(3)), NULL),
                "RSA of an empty exponent": _spki("1.2.840.113549.1.1.1", _tlv(0x30, _int(5) + _tlv(0x02, b"")), NULL),
                "RSA key and more": _spki("1.2.840.113549.1.1.1", _rsa_key(2048) + _int(1), NULL),
                "RSA key as an INTEGER": _spki("1.2.840.113549.1.1.1", _int(5), NULL),
                "RSA key not DER": _spki("1.2.840.113549.1.1.1", b"\x30\x80", NULL),
                "EC curve not an OID": _spki(EC, b"\x04" + b"\x01" * 64, _tlv(0x06, b"\x80\x01")),
                "algorithm not an OID": _tlv(0x30, _tlv(0x30, _tlv(0x04, b"x")) + _tlv(0x03, b"\x00\x01")),
                "algorithm empty": _tlv(0x30, _tlv(0x30, b"") + _tlv(0x03, b"\x00\x01")),
                "key not a BIT STRING": _tlv(0x30, _tlv(0x30, _tlv(0x06, _oid_der("1.3.101.112"))) + _tlv(0x04, b"\x00")),
                "BIT STRING empty": _tlv(0x30, _tlv(0x30, _tlv(0x06, _oid_der("1.3.101.112"))) + _tlv(0x03, b"")),
                "three parts": _tlv(0x30, _tlv(0x30, _tlv(0x06, _oid_der("1.3.101.112"))) + _tlv(0x03, b"\x00") * 2),
                "not a SEQUENCE": _tlv(0x31, _tlv(0x30, _tlv(0x06, _oid_der("1.3.101.112"))) + _tlv(0x03, b"\x00"))}

    def test_each_key(self):
        for name, spki in self.GOOD.items():
            for version in (True, False):
                self.assertIsNone(O.path_key_problem([_cert_der(spki, version)], at=AT), name)
        for want, cases in (("weak_key", self.WEAK), ("not_read", self.NOT_READ)):
            for name, spki in cases.items():
                for version in (True, False):
                    got = O.path_key_problem([_cert_der(spki, version)], at=AT)
                    self.assertEqual(got and got[0], want, (name, got))
        self.assertIn(O.ADMITTED, O.path_key_problem([_cert_der(self.WEAK["secp256k1"])], at=AT)[1])
        self.assertEqual(O.ADMITTED, "RSA of 3000 bits or more (1900 to 2999 bits before 2029-01-01), ECDSA on P-256, "
                         "P-384, P-521 or brainpoolP256r1/P384r1/P512r1, Ed25519, Ed448, ML-DSA, or SLH-DSA of 192 "
                         "or 256 bits")
        for spki in self.NOT_READ.values():
            self.assertEqual(O.path_key_problem([_cert_der(spki)], at=AT),
                             ("not_read", "certificate 0 of the path: its key is not read"))

    def test_eddsa_keys_off_the_subgroup(self):
        """0.9.0: an Ed25519 or Ed448 key of small or mixed order, or not decoded, is eddsa_point, at every place of the
        path, on every day (no proof of existence keeps it), in a file of certificates and in a token"""
        good, weak = _cert_der(_ed_spki(ED25519_GOOD)), _cert_der(self.WEAK["RSA 1024"])
        self.assertIsNone(O.path_key_problem([good, _cert_der(_ed_spki(ED448_GOOD))], at=AT))   # the control
        for spki in (_ed_spki(ED25519_GOOD), _ed_spki(ED448_GOOD), self.GOOD["ML-DSA-65"]):   # None, not another falsy
            self.assertIsNone(O._key(_cert_der(spki), AT))
        for name, key in ED_REFUSED.items():
            alg = "Ed25519" if len(key) == 32 else "Ed448"
            bad = _cert_der(_ed_spki(key))
            for version in (True, False):
                got = O.path_key_problem([_cert_der(_ed_spki(key), version)], at=AT)
                self.assertEqual(got and got[0], "eddsa_point", (name, got))
            self.assertRegex(O.path_key_problem([bad], at=AT)[1], r"^certificate 0 of the path: its %s key is refused "
                             r"\((key_not_decodable|small_order_key|mixed_order_key)\)$" % alg)
            for at in ("1970-01-01", "2019-09-30", "9999-12-31"):
                self.assertEqual(O.path_key_problem([bad], at=at)[0], "eddsa_point", (name, at))
            for i, path in enumerate(([bad, good, good], [good, bad, good], [good, good, bad])):   # signer, sub, anchor
                self.assertEqual(O.path_key_problem(path, at=AT)[1][:16], "certificate %d of" % i, name)
            self.assertEqual(O.path_key_problem([weak, bad], at=AT)[0], "weak_key")   # the first of the path
            self.assertEqual(O.path_key_problem([bad, weak], at=AT)[0], "eddsa_point")
            b64 = base64.b64encode(bad)
            pem = b"-----BEGIN CERTIFICATE-----\n" + b64 + b"\n-----END CERTIFICATE-----\n"
            self.assertEqual(O.admitted_certificates(pem, at=AT), (b"", ["eddsa_point"]), name)
            sd = (_tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0xA0, good + bad)
                  + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
            reply = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00"))
                         + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, sd))))
            self.assertEqual(O.token_with_admitted_certificates(reply, at=AT)[1], ["eddsa_point"], name)
        self.assertEqual(O.KEY_REASONS, ("weak_key", "not_read", "eddsa_point", "rsa_key"))

    RSA_REFUSED = {"a prime of 3217 bits": (M3217, 65537, "modulus_not_composite"),
                   "a prime of 2203 bits": (M2203, 65537, "modulus_not_composite"),
                   "a prime, e = 3": (M3217, 3, "modulus_not_composite"),
                   "the prime 757": (757, 65537, "modulus_not_composite"), "1": (1, 65537, "modulus_not_composite"),
                   "a strong pseudoprime to 2, 829 * 1657": (1373653, 65537, "modulus_not_composite"),
                   "a power of a prime, 25": (M127 ** 25, 65537, "modulus_power"),
                   "a square of a prime": (M1279 ** 2, 65537, "modulus_power"),
                   "a square of a modulus": (_rsa_n(1536) ** 2, 65537, "modulus_power"),
                   "a cube of a modulus": (_rsa_n(1024) ** 3, 65537, "modulus_power"),
                   "757^331, c near bits / 9": (757 ** 331, 65537, "modulus_power"),
                   "757^853, 8159 bits": (757 ** 853, 65537, "modulus_power"),
                   "3 times a prime": (3 * M3217, 65537, "modulus_small_factor"),
                   "751 times": (751 * (_rsa_n(3072) // 757), 65537, "modulus_small_factor"),
                   "even": (2 * M3217, 65537, "modulus_even"), "even, 2^3072": (1 << 3072, 65537, "modulus_even"),
                   "e = 1": (_rsa_n(3072), 1, "exponent_one"), "e = 65538": (_rsa_n(3072), 65538, "exponent_even"),
                   "e = 2^16": (_rsa_n(3072), 2 ** 16, "exponent_even"), "e = 0": (_rsa_n(3072), 0, "exponent_even"),
                   "e even, n prime": (M3217, 2 ** 255, "exponent_even"),
                   "8193 bits": (_rsa_n(8193), 65537, "modulus_too_large"),
                   "8193 bits, 2^8192 + 1": ((1 << 8192) + 1, 65537, "modulus_too_large")}

    def test_rsa_keys_anyone_signs_under(self):
        """0.9.0: an RSA key that fails NIST SP 800-89 5.3.3 tests 3 to 5, or has e = 1, is rsa_key, at every place of
        the path, on every day, with any parameters, in a file of certificates and in a token"""
        good, weak = _cert_der(self.GOOD["RSA 2048"]), _cert_der(self.WEAK["RSA 1024"])
        for name, (n, e, why) in self.RSA_REFUSED.items():
            for oid, params, family in (("1.2.840.113549.1.1.1", NULL, "RSA"), ("1.2.840.113549.1.1.10", b"", "RSA-PSS"),
                                        ("1.2.840.113549.1.1.1", b"", "RSA"), ("1.2.840.113549.1.1.10", NULL, "RSA-PSS")):
                bad = _cert_der(_spki(oid, _rsa_key(0, e, n), params))
                for version in (True, False):
                    got = O.path_key_problem([_cert_der(_spki(oid, _rsa_key(0, e, n), params), version)], at=AT)
                    self.assertEqual(got, ("rsa_key", "certificate 0 of the path: its %s key is refused (%s)"
                                           % (family, why)), name)
            for at in ("1970-01-01", "2019-09-30", "9999-12-31"):
                self.assertEqual(O.path_key_problem([bad], at=at)[0], "rsa_key", (name, at))
            for i, path in enumerate(([bad, good, good], [good, bad, good], [good, good, bad])):   # signer, sub, anchor
                self.assertEqual(O.path_key_problem(path, at=AT)[1][:16], "certificate %d of" % i, name)
            self.assertEqual(O.path_key_problem([weak, bad], at=AT)[0], "weak_key")   # the first of the path
            self.assertEqual(O.path_key_problem([bad, weak], at=AT)[0], "rsa_key")
            pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(bad) + b"\n-----END CERTIFICATE-----\n"
            self.assertEqual(O.admitted_certificates(pem, at=AT), (b"", ["rsa_key"]), name)
            sd = (_tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0xA0, good + bad)
                  + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
            reply = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00"))
                         + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, sd))))
            self.assertEqual(O.token_with_admitted_certificates(reply, at=AT)[1], ["rsa_key"], name)
        # the bounds, each on its admitted side: 757 times, 8192 bits, e = 3 and e = 2^256 + 1 (weak_key, by the day)
        for n, e, want in ((_rsa_n(3072), 65537, None), (_rsa_n(8192), 65537, None), (_rsa_n(3072), 3, "weak_key"),
                           (_rsa_n(3072), 2 ** 256 + 1, "weak_key"), (_rsa_n(3072), 2 ** 16 + 1, None)):
            got = O.path_key_problem([_cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(0, e, n), NULL))], at=AT)
            self.assertEqual(got and got[0], want, (n.bit_length(), e))
        self.assertEqual(_rsa_n(8192).bit_length(), 8192)
        self.assertEqual(O.RSA_MAX_BITS, 8192)

    def test_the_reason_names_the_exponent(self):
        """0.10.0: weak_key as before (a work runs its second check on that word alone), and the message says exponent"""
        says = "its key is not admitted (its RSA exponent is not over 2^16 and under 2^256; %s)" % O.ADMITTED
        for e in (3, 17, 43147, 65535, 2 ** 256 + 1, 2 ** 4096 + 1):   # 3 and 43147: roots of Debian ca-certificates
            for oid, params in (("1.2.840.113549.1.1.1", NULL), ("1.2.840.113549.1.1.10", b"")):
                for bits in (2048, 1024):
                    der = _cert_der(_spki(oid, _rsa_key(bits, e), params))
                    self.assertEqual(O.path_key_problem([der], at=AT), ("weak_key", "certificate 0 of the path: " + says), e)
                    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der) + b"\n-----END CERTIFICATE-----\n"
                    self.assertEqual(O.admitted_certificates(pem, at=AT), (b"", ["weak_key"]))
        for name in ("RSA 1024", "RSA without NULL", "secp256k1", "RSA negative exponent"):   # another cause: not named
            self.assertEqual(O.path_key_problem([_cert_der(self.WEAK[name])], at=AT),
                             ("weak_key", "certificate 0 of the path: its key is not admitted (%s)" % O.ADMITTED), name)
        self.assertEqual(O.KEY_REASONS, ("weak_key", "not_read", "eddsa_point", "rsa_key"))

    def test_an_rsa_key_alone(self):
        """0.10.0: rsa_key_problem answers for (n, e) as path_key_problem does for a certificate of that key"""
        rng = random.Random(20261226)
        moduli = [n for n, _, _ in self.RSA_REFUSED.values()] + [_rsa_n(b) for b in (
            1023, 1024, 1899, 1900, 2048, 2999, 3000, 3072, 8192, 8193)] + [0, 1, 2, 3, 757, 757 ** 2, M127, 1 << 80000 | 1]
        moduli += [rng.getrandbits(b) | 1 << (b - 1) for b in range(1, 600, 7)]
        exponents = [0, 1, 2, 3, 43147, 65535, 65536, 65537, 65539, 2 ** 256 - 1, 2 ** 256, 2 ** 256 + 1, 1 << 80000,
                     1 << 80000 | 1]
        seen = set()
        for n, e in itertools.product(moduli, exponents):
            der = _cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(0, e, n), NULL))
            for at in ("1970-01-01", "2019-09-30", "2019-10-01", "2028-12-31", "2029-01-01"):
                got = O.rsa_key_problem(n, e, at=at)
                path = O.path_key_problem([der], at=at)
                self.assertEqual(got and (got[0], "certificate 0 of the path: " + got[1]), path, (n.bit_length(), e, at))
                seen.add(got and got[0])
        self.assertEqual(seen, {None, "weak_key", "rsa_key"})
        p = _prime(2048, rng)   # the case of a JWK: anyone computes the private exponent of a prime modulus
        d = pow(65537, -1, p - 1)
        self.assertEqual(pow(pow(12345, d, p), 65537, p), 12345)
        self.assertEqual(O.rsa_key_problem(p, 65537, at=AT), ("rsa_key", "its RSA key is refused (modulus_not_composite)"))
        self.assertIsNone(O.rsa_key_problem(_prime(1024, rng) * _prime(1025, rng), 65537, at=AT))   # the control
        for n, e in ((-5, 65537), (_rsa_n(2048), -3), (-1, -1), (-_rsa_n(2048), 65537), (0, -1), (-(1 << 80000), 3)):
            self.assertEqual(O.rsa_key_problem(n, e, at=AT), O.NOT_READ, e)
        good = _rsa_n(2048)
        for other in (True, False, None, 65537.0, "65537", b"\x01\x00\x01", [65537], Fraction(65537), eo):
            with self.assertRaises(TypeError, msg=repr(other)):
                O.rsa_key_problem(good, other, at=AT)
            with self.assertRaises(TypeError, msg=repr(other)):
                O.rsa_key_problem(other, 65537, at=AT)
        for at in ("2026-13-01", "", "2026-1-1", "1969-12-31"):
            with self.assertRaises(ValueError, msg=at):
                O.rsa_key_problem(good, 65537, at=at)
        with self.assertRaises(TypeError):
            O.rsa_key_problem(good, 65537)        # the day is never assumed
        with self.assertRaises(TypeError):
            O.rsa_key_problem(good, 65537, AT)    # by name only
        with mock.patch.object(O, "_modulus_problem", side_effect=AssertionError("tested")):   # no work over the bound
            self.assertEqual(O.rsa_key_problem(1 << 10 ** 7 | 1, 65537, at=AT)[1],
                             "its RSA key is refused (modulus_too_large)")
            self.assertEqual(O.rsa_key_problem(good, 1 << 10 ** 7, at=AT)[1], "its RSA key is refused (exponent_even)")

    def test_rsa_sign_cache_and_work(self):
        """0.9.0 (review of d221463): an INTEGER written without its leading zero octet is read without a sign, as
        openssl reads it, and judged first by the tests (a root with a prime modulus written so passes `openssl verify`,
        OpenSSL 3.0.22); the answers kept are for moduli of RSA_MAX_BITS at most, never for an exponent; one call tests
        RSA keys up to RSA_WORK, an eighth of it for the certificates of a token, and the next is not_read"""
        n = 3 * ((1 << 3070) + 1)
        self.assertEqual((n.bit_length(), n % 2), (3072, 1))
        for name, key, want in (
                ("a multiple of 3 without its zero octet", _tlv(0x02, n.to_bytes(384, "big")) + _int(65537), "rsa_key"),
                ("the same, e without its zero octet", _tlv(0x02, n.to_bytes(384, "big")) + _tlv(0x02, b"\x81\x00\x01"),
                 "rsa_key"),
                ("e even without its zero octet", _int(_rsa_n(3072)) + _tlv(0x02, b"\x81\x00\x00"), "rsa_key"),
                ("a modulus that passes, without its zero octet", _tlv(0x02, _rsa_n(3072).to_bytes(384, "big"))
                 + _int(65537), "weak_key")):
            got = O.path_key_problem([_cert_der(_spki("1.2.840.113549.1.1.1", _tlv(0x30, key), NULL))], at=AT)
            self.assertEqual(got and got[0], want, name)
        O._modulus_problem.cache_clear()
        self.assertEqual(O._rsa_problem((1 << 80000) | 1, 65537), "modulus_too_large")
        self.assertEqual(O._rsa_problem(_rsa_n(2048), 1 << 80000), "exponent_even")
        self.assertEqual(O._modulus_problem.cache_info().currsize, 0)   # neither is kept
        self.assertIsNone(O._rsa_problem(_rsa_n(2048), 65537))
        self.assertIsNone(O._rsa_problem(_rsa_n(2048), (1 << 80000) | 1))
        info = O._modulus_problem.cache_info()
        self.assertEqual((info.misses, info.hits, info.currsize, info.maxsize), (1, 1, 1, 1024))   # by n alone
        self.assertEqual(O.RSA_WORK, 8192)

        def cert(bits):
            return _cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(bits), NULL))

        def reply(certs):
            sd = (_tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0xA0, b"".join(certs))
                  + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
            return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, sd))))
        other = _cert_der(self.GOOD["ML-DSA-65"])   # a key that takes no work (0.9.1: Ed25519 takes some)
        for bits, most in ((8192, 16), (4096, 128), (3072, 303), (2048, 1024), (1025, 1024), (1024, 8192)):
            c = cert(bits)
            day = "2010-01-01" if bits < 1900 else AT   # a day the size is admitted on
            self.assertIsNone(O.path_key_problem([c] * most + [other], at=day), bits)
            self.assertEqual(O.path_key_problem([c] * most + [other, c], at=day),
                             ("not_read", "certificate %d of the path: its key is not read" % (most + 1)), bits)
            pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(c) + b"\n-----END CERTIFICATE-----\n"
            self.assertEqual(O.admitted_certificates(pem * most, at=day)[1], [], bits)
            kept, out = O.admitted_certificates(pem * (most + 2), at=day)
            self.assertEqual((kept.count(b"BEGIN"), out), (most, ["not_read"] * 2), bits)
            token = most // 8
            self.assertEqual(O.token_with_admitted_certificates(reply([c] * token), at=day)[1], [], bits)
            self.assertEqual(O.token_with_admitted_certificates(reply([c] * token + [other, c]), at=day)[1], ["not_read"],
                             bits)
        # a key over RSA_MAX_BITS, an even one and keys that are no RSA keys take nothing of the work
        big = _cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(0, 65537, _rsa_n(8193)), NULL))
        self.assertEqual(O.admitted_certificates(
            b"".join(b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(x) + b"\n-----END CERTIFICATE-----\n"
                     for x in [big] * 40 + [other] * 40 + [cert(8192)] * 16), at=AT)[1], ["rsa_key"] * 40)

    def test_eddsa_work(self):
        """0.9.1: each Ed25519 key takes 1 of RSA_WORK and each Ed448 key 4, so one token holds at most 1024 and 256 of
        them (an eighth), and the next is not_read; before, 1000 copies of one Ed448 certificate took 10.3 s"""
        self.assertEqual(O.EDDSA_WORK, {"1.3.101.112": 1, "1.3.101.113": 4})
        # the point check of a key is run once and its answer kept: the bounds are counts of keys, and the same three keys
        # 35409 times took over 300 s on a macOS runner on Intel with Python 3.9
        once = mock.patch.dict(O._POINT, {o: (name, functools.lru_cache(None)(f)) for o, (name, f) in O._POINT.items()})
        once.start()
        self.addCleanup(once.stop)

        def reply(certs):
            sd = (_tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + _tlv(0xA0, b"".join(certs))
                  + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
            return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, sd))))
        for name, cost in (("Ed25519", 1), ("Ed448", 4)):
            c = _cert_der(self.GOOD[name])
            most = O.RSA_WORK // 8 // cost
            self.assertEqual(O.token_with_admitted_certificates(reply([c] * most), at=AT)[1], [], name)
            self.assertEqual(O.token_with_admitted_certificates(reply([c] * (most + 2)), at=AT)[1], ["not_read"] * 2, name)
            most = O.RSA_WORK // cost
            self.assertIsNone(O.path_key_problem([c] * most, at=AT), name)
            self.assertEqual(O.path_key_problem([c] * (most + 1), at=AT)[0], "not_read", name)
            pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(c) + b"\n-----END CERTIFICATE-----\n"
            self.assertEqual(O.admitted_certificates(pem * (most + 1), at=AT)[1], ["not_read"], name)
        mixed = [_cert_der(self.GOOD["Ed448"])] * 200 + [_cert_der(self.GOOD["Ed25519"])] * 224   # 800 + 224 = 1024
        self.assertEqual(O.token_with_admitted_certificates(reply(mixed), at=AT)[1], [])
        self.assertEqual(O.token_with_admitted_certificates(reply(mixed + mixed[-1:]), at=AT)[1], ["not_read"])
        # the work is taken before the point check (a key over the bound is never tested), by a key the check refuses
        # as by one it takes, and it is one work with the RSA keys
        calls = []
        counted = {o: (name, lambda pub, f=f: calls.append(1) or f(pub)) for o, (name, f) in O._POINT.items()}
        c = _cert_der(self.GOOD["Ed448"])
        with mock.patch.dict(O._POINT, counted):
            self.assertEqual(O.token_with_admitted_certificates(reply([c] * 300), at=AT)[1], ["not_read"] * 44)
        self.assertEqual(len(calls), 256)
        bad = _cert_der(_ed_spki(ED_REFUSED["Ed25519 of mixed order 1"]))
        self.assertEqual(O.token_with_admitted_certificates(reply([bad] * 1030), at=AT)[1],
                         ["eddsa_point"] * 1024 + ["not_read"] * 6)
        rsa = _cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(8192), NULL))
        self.assertEqual(O.token_with_admitted_certificates(reply([rsa, rsa, c]), at=AT)[1], ["not_read"])
        self.assertEqual(O.token_with_admitted_certificates(reply([c, rsa, rsa]), at=AT)[1], ["not_read"])

    def test_rsa_moduli_generated(self):
        """the tests of SP 800-89 5.3.3 against an oracle written here: every odd n of a range by trial division, and
        random keys of the shapes anyone signs under (primes, powers, small factors) and of two primes"""
        rng = random.Random(20261222)
        under = [q for q in range(3, 752, 2) if all(q % f for f in range(3, q, 2))]
        self.assertEqual((len(under), under[-1]), (132, 751))
        self.assertEqual(O._UNDER_752, math.prod(under))
        # the exponents c of the test of powers: the odd primes up to 8192 / 9 (757^c is at least 2^(9c))
        self.assertEqual(O._ODD_PRIMES, [q for q in range(3, 911, 2) if all(q % f for f in range(3, q, 2))])

        def trial(m):   # the smallest factor of m over 1, by division
            return next((f for f in range(3, math.isqrt(m) + 1, 2) if m % f == 0), m)

        def power(m):
            return any(round(m ** (1 / c)) ** c == m for c in range(2, m.bit_length() + 1))
        for m in range(757 ** 2 - 20000, 757 ** 2 + 20000, 2):   # odd, over and under 757^2
            f = trial(m)
            want = ("modulus_small_factor" if f < 752 else "modulus_not_composite" if f == m
                    else "modulus_power" if power(m) else None)
            self.assertEqual(O._rsa_problem(m, 65537), want, m)
        for bits in (256, 512, 1024):
            p, q = _prime(bits, rng), _prime(bits, rng)
            self.assertIsNone(O._rsa_problem(p * q, 65537), bits)
            self.assertEqual(O._rsa_problem(p, 65537), "modulus_not_composite", bits)
            for k in (2, 3, 5):
                self.assertEqual(O._rsa_problem(p ** k, 65537), "modulus_power", (bits, k))
            self.assertEqual(O._rsa_problem((p * q) ** 2, 65537), "modulus_power", bits)
            for f in (3, 5, 743, 751):
                self.assertEqual(O._rsa_problem(f * p * q, 65537), "modulus_small_factor", (bits, f))
            self.assertEqual(O._rsa_problem(757 * p, 65537), None, bits)
            self.assertEqual(O._rsa_problem(2 * p * q, 65537), "modulus_even", bits)
            self.assertEqual(O._rsa_problem(p * q, 1), "exponent_one", bits)
            self.assertEqual(O._rsa_problem(p * q, rng.getrandbits(64) << 1), "exponent_even", bits)
        # Miller-Rabin is not Fermat's test, and its base is 2: found by a search of p * q, 757 <= p < q < 40000
        for n in (1735841, 12854437, 4922413):   # 2^(n - 1) = 1 mod n, not strong pseudoprimes to 2: composite
            self.assertEqual((pow(2, n - 1, n), O._rsa_problem(n, 65537)), (1, None), n)
        for n in (2387797, 5256091, 7883731):    # strong pseudoprimes to 2, not to 3: refused, as a prime would be
            self.assertEqual(O._rsa_problem(n, 65537), "modulus_not_composite", n)
            self.assertLess(trial(n), n)
        for bad in (1 << 8192 | 1, 1 << 16384 | 1):
            self.assertEqual(O._rsa_problem(bad, 65537), "modulus_too_large")

    def test_the_day(self):
        """RSA has the days of registry.KEY_SIZES (ECCG ACM v3.0, EU DSS 6.5.2); a proof of existence before the day keeps
        the key"""
        for bits, kind, last, first in ((1024, "1", "2019-09-30", "2019-10-01"), (1536, "1", "2019-09-30", "2019-10-01"),
                                        (1899, "10", "2019-09-30", "2019-10-01"), (1900, "1", "2028-12-31", "2029-01-01"),
                                        (2048, "1", "2028-12-31", "2029-01-01"), (2999, "10", "2028-12-31", "2029-01-01"),
                                        (2048, "10", "2028-12-31", "2029-01-01")):
            spki = _spki("1.2.840.113549.1.1." + kind, _rsa_key(bits), NULL if kind == "1" else b"")
            self.assertIsNone(O.path_key_problem([_cert_der(spki)], at=last), (bits, kind, last))
            self.assertEqual(O.path_key_problem([_cert_der(spki)], at=first)[0], "weak_key", (bits, kind, first))
            self.assertIsNone(O.path_key_problem([_cert_der(spki)], at="1970-01-01"), (bits, kind))
        for spki in (_spki("1.2.840.113549.1.1.10", _rsa_key(3000)), _spki("1.2.840.113549.1.1.1", _rsa_key(3000), NULL)):
            self.assertIsNone(O.path_key_problem([_cert_der(spki)], at="9999-12-31"))   # 3000 bits or more: no day
        weak = _cert_der(_spki("1.2.840.113549.1.1.1", _rsa_key(1023), NULL))
        self.assertEqual(O.path_key_problem([weak], at="1970-01-01")[0], "weak_key")     # under 1024 bits: no day
        for spki in (self.GOOD["Ed25519"], self.GOOD["1.2.840.10045.3.1.7"], self.GOOD["ML-DSA-65"]):
            self.assertIsNone(O.path_key_problem([_cert_der(spki)], at="9999-12-31"))
        self.assertEqual(O.path_key_problem([_cert_der(self.WEAK["secp256k1"])], at="1970-01-01")[0], "weak_key")
        old = O.token_with_admitted_certificates(_tlv(0x30, _tlv(0x30, b"")), at="2019-09-30")
        self.assertEqual(old, (_tlv(0x30, _tlv(0x30, b"")), []))
        self.assertEqual(O.admitted_certificates(b"", at="2019-09-30")[0], b"")
        for good in ("2029-09-29", "1970-01-01", "9999-12-31", "2028-02-29"):
            self.assertIsNone(O.path_key_problem([], at=good))
        for bad in ("2026-12-21T00:00:00", "26-12-21", "2026-13-01", "2026-02-30", "1969-12-31", "", "2026-1-01",
                    "２０２６-12-21", "2026-12-21\n"):
            for f in (O.path_key_problem, O.admitted_certificates, O.token_with_admitted_certificates):
                with self.assertRaises(ValueError, msg=(bad, f)):
                    f([] if f is O.path_key_problem else b"", at=bad)
        for bad in (None, 2026, b"2026-12-21"):
            for f in (O.path_key_problem, O.admitted_certificates, O.token_with_admitted_certificates):
                with self.assertRaises(TypeError, msg=(bad, f)):
                    f([] if f is O.path_key_problem else b"", at=bad)

    def test_a_certificate_not_read(self):
        good = _cert_der(self.GOOD["Ed25519"])
        tbs = O._der_items(O._der_items(good)[0][1])[0][1]
        fields = O._der_items(tbs)
        for bad in (b"", b"\x30", good + b"\x00", good[:-1], _tlv(0x31, O._der_items(good)[0][1]), good + good,
                    _tlv(0x30, _tlv(0x30, tbs)),                                                    # two parts
                    _tlv(0x30, _tlv(0x31, tbs) + _tlv(0x30, b"") + _tlv(0x03, b"\x00")),            # tbs a SET
                    _tlv(0x30, _tlv(0x30, b"".join(_tlv(t, v) for t, v in fields[:-1]))           # no key
                         + _tlv(0x30, b"") + _tlv(0x03, b"\x00")),
                    _tlv(0x30, _tlv(0x30, b"".join(_tlv(t, v) for t, v in fields[:-1]) + _tlv(0x31, fields[-1][1]))
                         + _tlv(0x30, b"") + _tlv(0x03, b"\x00"))):                                   # key a SET
            self.assertEqual(O.path_key_problem([bad], at=AT)[0], "not_read", bad[:8].hex())

    def test_the_path(self):
        good, weak = _cert_der(self.GOOD["RSA 2048"]), _cert_der(self.WEAK["RSA 1024"])
        self.assertIsNone(O.path_key_problem([], at=AT))
        self.assertIsNone(O.path_key_problem([good, bytearray(good)], at=AT))
        for path, at in (([weak, good, good], 0), ([good, weak, good], 1), ([good, good, weak], 2), ([good, weak, weak], 1)):
            self.assertEqual(O.path_key_problem(path, at=AT),
                             ("weak_key", "certificate %d of the path: its key is not admitted (%s)" % (at, O.ADMITTED)))
        for bad in ("x", None, [1], memoryview(good)):
            with self.assertRaises(TypeError):
                O.path_key_problem([good, bad], at=AT)

    def test_a_file_of_certificates(self):
        def pem(der, kind=b"CERTIFICATE", eol=b"\n"):
            b64 = base64.b64encode(der)
            lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
            return eol.join([b"-----BEGIN " + kind + b"-----", *lines, b"-----END " + kind + b"-----", b""])
        a, b = pem(_cert_der(self.GOOD["Ed25519"])), pem(_cert_der(self.GOOD["RSA 2048"]), eol=b"\r\n")
        w = pem(_cert_der(self.WEAK["secp256k1"]))
        kept, out = O.admitted_certificates(b"text\n" + a + w + b + pem(b"\x30\x00"), at=AT)
        self.assertEqual(out, ["weak_key", "not_read"])
        self.assertEqual(O._certificates(kept), O._certificates(a + b))           # the order kept
        self.assertEqual(O.admitted_certificates(a + b, at=AT), (a.rstrip(b"\n") + b"\n" + b.rstrip(b"\r\n") + b"\n", []))
        self.assertEqual(O.admitted_certificates(w, at=AT), (b"", ["weak_key"]))
        self.assertEqual(O.admitted_certificates(pem(b"!!!!"), at=AT), (b"", ["not_read"]))   # not base64
        for other in (a + pem(_cert_der(self.GOOD["Ed25519"]), b"TRUSTED CERTIFICATE"), b"", b"x",
                      a + pem(b"x", b"X509 CRL")):
            self.assertEqual(O.admitted_certificates(other, at=AT), (b"", ["not a file of certificates alone"]), other)
        lines = a.split(b"\n")
        lines[1] = lines[1][:10] + b"!" + lines[1][10:]                                  # not base64
        self.assertEqual(O.admitted_certificates(b"\n".join(lines), at=AT), (b"", ["not_read"]))

    def test_lengths_written_in_their_shortest_form(self):
        for n in (0, 1, 127, 128, 255, 256, 65535, 65536):
            v = b"x" * n
            self.assertEqual(O._der_items(O._tlv(0x04, v)), [(0x04, v)], n)
        self.assertEqual(O._tlv(0x04, b"x" * 128)[:3], b"\x04\x81\x80")

    def test_the_certificates_of_a_token(self):
        good, weak = _cert_der(self.GOOD["RSA 2048"]), _cert_der(self.WEAK["secp256k1"])

        def reply(certs, crls=b""):
            sd = (_tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0x30, b"") + (_tlv(0xA0, certs) if certs is not None else b"")
                  + crls + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
            return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x00")) + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, sd))))
        whole = reply(good + good)
        self.assertEqual(O.token_with_admitted_certificates(whole, at=AT), (whole, []))     # unchanged, byte for byte
        self.assertEqual(O.token_with_admitted_certificates(reply(good + weak + good), at=AT), (whole, ["weak_key"]))
        self.assertEqual(O.token_with_admitted_certificates(reply(weak + good, _tlv(0xA1, b"")), at=AT),
                         (reply(good, _tlv(0xA1, b"")), ["weak_key"]))
        self.assertEqual(O.token_with_admitted_certificates(reply(weak), at=AT), (reply(None), ["weak_key"]))   # no field
        self.assertEqual(O.token_with_admitted_certificates(reply(_tlv(0xA1, b"x") + good), at=AT),
                         (reply(good), ["not_read"]))
        self.assertEqual(O.token_with_admitted_certificates(reply(None), at=AT), (reply(None), []))
        alone = _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x02")))
        self.assertEqual(O.token_with_admitted_certificates(alone, at=AT), (alone, []))     # a rejection: no token
        for bad in (b"", whole + b"\x00", whole[:-1], _tlv(0x31, O._der_items(whole)[0][1]), reply(b"\x30\x80"),
                    _reply("608648016503040201", content_tag=0xA1), _reply("608648016503040201", token_tag=0x31),
                    _reply("608648016503040201", sd_tag=0x31), _tlv(0x30, _tlv(0x30, b"") * 3),
                    _tlv(0x30, _tlv(0x30, b"") + _tlv(0x30, _tlv(0x06, b"\x2a")
                                                     + _tlv(0xA0, _tlv(0x30, _tlv(0x02, b"\x03"))))),
                    _tlv(0x30, _tlv(0x30, b"") + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(0x30, b"") * 2))),
                    _tlv(0x30, _tlv(0x30, b"") + _tlv(0x30, _tlv(0x06, b"\x2a") + _tlv(0xA0, _tlv(
                        0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + _tlv(0xA0, b"")))))):   # three parts
            self.assertIsNone(O.token_with_admitted_certificates(bad, at=AT), bad.hex()[:40])


if __name__ == "__main__":
    sys.exit(unittest.main())
