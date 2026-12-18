# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "A check by openssl", with the openssl of the system, and an openssl written here that fails as asked."""
import datetime
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import _common  # noqa: F401
from nucleo import openssl as O

ENV = dict(os.environ)
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
       "authorityKeyIdentifier = none\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n"
       "subjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n[ ca0 ]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
       "keyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n"
       "[ req ]\ndistinguished_name = dn\n[ dn ]\n")
DIGEST = "ab" * 32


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
        """-auth_level 1 alone is not enough: OpenSSL 1.1.1 knows it and accepts SHA-1 there; it must be NotRun"""
        self.assertEqual(O.CHAIN, ("-auth_level", "1", "-propquery", ""))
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

    def cert(self, name, cn, ext, by=None, md="sha256"):
        self.do("genrsa", "-out", self.p(name + ".key"), "2048")
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out",
                self.p(name + ".csr"))
        signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
        self.do("x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-" + md, "-days", "2",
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
            signed_sha1 = md == "sha1" and O.weak_token_signature(reply) is not None
            if md == "sha1":
                # which case ran is written in the log; where NUCLEO_REQUIRE_SHA1_TOKEN is set (the Linux runners of
                # the CI) a token not signed over SHA-1 is a failure, so the positive controls cannot be lost unseen
                sys.stderr.write("rule 5: token of ts -reply signed over SHA-1: %s ... " % ("yes" if signed_sha1 else "no"))
                self.assertTrue(signed_sha1 or not os.environ.get("NUCLEO_REQUIRE_SHA1_TOKEN"),
                                "openssl did not sign the token over SHA-1")
            if md == "sha1" and not signed_sha1:
                reply = _with_digest_oid(reply, "2b0e03021a")
            self.assertEqual(O.weak_token_signature(reply), why, md)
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
                self.assertEqual(O.weak_token_signature(alias),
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
                why = O.weak_token_signature(_reply(oid, sid))
                if name == "SHA-256":
                    self.assertIsNone(why)
                else:
                    self.assertEqual(why, "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name)
        self.assertEqual(O.WEAK_DIGESTS["1.3.14.3.2.26"], "SHA-1")

    def test_the_list_of_digests_is_closed(self):
        """SHA-2 and SHA-3 pass; any other identifier is a reason, by its number. On f01c9a1 each of the seven gave
        None, and openssl reads the first three as SHA-1, MD5 and MD4"""
        for n in range(1, 11):
            for sid in (0x30, 0x80):
                self.assertIsNone(O.weak_token_signature(_reply("60864801650304020%x" % n, sid)), n)
        self.assertEqual(len(O.SIGNER_DIGESTS), 10)
        for dotted, oid in (("1.2.840.113549.1.1.5", "2a864886f70d010105"), ("1.2.840.113549.1.1.4", "2a864886f70d010104"),
                            ("1.2.840.113549.1.1.3", "2a864886f70d010103"), ("1.3.36.3.2.1", "2b24030201"),
                            ("1.2.840.10045.4.1", "2a8648ce3d0401"), ("2.16.840.1.101.3.4.2.11", "60864801650304020b"),
                            ("2.16.840.1.101.3.4.2.0", "608648016503040200")):
            for sid in (0x30, 0x80):
                self.assertEqual(O.weak_token_signature(_reply(oid, sid)),
                                 "the token's signature is made over the algorithm %s (SignerInfo digestAlgorithm)" % dotted)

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
        self.assertIn("MD5", O.weak_token_signature(first))
        self.assertIsNone(O.weak_token_signature(good))
        self.assertIn("MD5", O.weak_token_signature(weak))
        self.assertIn("MD5", O.weak_token_signature(both))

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
            self.assertIsNotNone(O.weak_token_signature(bad), bad.hex())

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
            self.assertEqual(O.weak_token_signature(_reply(bad)), "the token's SignerInfo is not read", bad)
        for cut in (b"\x30\x81", b"\x30\x82\x01", b"\x30\x03\x30\x81"):
            self.assertIsNotNone(O.weak_token_signature(cut), cut.hex())

    def test_a_rejection_without_a_token_is_left_to_its_status(self):
        self.assertIsNone(O.weak_token_signature(_tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x02")))))


if __name__ == "__main__":
    sys.exit(unittest.main())
