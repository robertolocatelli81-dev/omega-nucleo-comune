# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "A check by openssl", rule 9: `token_check` on tokens openssl signs, against `ts -verify` where that reads
them; and an evidence record whose time-stamps are real, "Evidence records"."""
import base64
import hashlib
import itertools
import os
import subprocess
import time
import unittest
from unittest import mock

import _common  # noqa: F401
import test_openssl as C
from nucleo import evidence_record as E
from nucleo import openssl as O
from nucleo import rfc3161 as T
from test_evidence_record import replace, walk
from test_token_time import tlv

IMPRINT = hashlib.sha256(b"data").digest()
OK, NO = ("verified", ""), "not_established"
DAY = 86400
OPENSSL3 = C._openssl3() or os.environ.get("NUCLEO_REQUIRE_OPENSSL3")


class Tokens(unittest.TestCase):
    """a root (3650 days), a CA and a TSA under it; the helpers of test_openssl.Chains"""
    setUp0, p, put, pem = C.Chains.setUp, C.Chains.p, C.Chains.put, C.Chains.pem
    do, cert, KEYS = C.Chains.do, C.Chains.cert, C.Chains.KEYS

    def setUp(self):
        self.setUp0()
        self.cert("root", "r", "ca", key="p256", days="3650")
        self.cert("sub", "s", "ca", "root", key="p256", days="3650")
        self.cert("tsa", "t", "tsa", "sub", key="p256")   # 2 days
        self.now = int(time.time()) + 600   # after every certificate a slow machine makes in one test (300 s in the CI)

    def token(self, by="tsa", imprint=IMPRINT, name="sha256", certs=("sub",), signed="sha256", more=""):
        q, r = self.p("q.tsq"), self.p("r.tsr")
        self.put("in.pem", b"".join(self.pem(c) for c in certs))
        self.put("serial", b"01\n")
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", by + ".crt", by + ".key", "in.pem")}
        self.put("tsa.cnf", ("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n%s"
                             "signer_digest = %s\ndefault_policy = 1.2.3.4.1\ndigests = sha256, sha512\n"
                             "ess_cert_id_alg = sha256\n%s"
                             % (c["serial"], c[by + ".crt"], c[by + ".key"], "certs = %s\n" % c["in.pem"] if certs else "",
                                signed, more)).encode())
        self.do("ts", "-query", "-digest", imprint.hex(), "-" + name, *(["-cert"] if certs else []), "-out", q)
        self.do("ts", "-reply", "-queryfile", q, "-config", self.p("tsa.cnf"), "-section", "t1", "-token_out", "-out", r)
        with open(r, "rb") as f:
            return f.read()

    def check(self, token, anchors=("root",), at=None, imprint=IMPRINT, name="sha256", untrusted=()):
        pem = None if anchors is None else b"".join(self.pem(a) for a in anchors)
        got = T.token_check(pem, env=C.ENV, timeout=60, untrusted=b"".join(self.pem(u) for u in untrusted))(
            token, name, imprint, self.now if at is None else at)
        self.assertIn(got[1], T.WHY + ("",))
        self.assertEqual(got[0] == "verified", got[1] == "")
        self.assertEqual(got[0] == "violated", got[1] in ("imprint", "signature"))
        return got

    def by_ts(self, token, anchors=("root",), at=None):
        """the answer of `ts -verify`, on the same token and anchors"""
        ca = self.put("ca.pem", b"".join(self.pem(a) for a in anchors))
        r = C.run(["ts", "-verify", *O.CHAIN, "-digest", IMPRINT.hex(), "-token_in", "-in", self.put("t.tst", token),
                   "-CAfile", ca, "-attime", str(self.now if at is None else at)])
        return r.returncode == 0


@unittest.skipUnless(OPENSSL3, "the options of rule 2 need OpenSSL 3")
class Check(Tokens):
    def test_the_same_answer_as_ts_verify(self):
        self.cert("other", "x", "ca", key="p256")
        self.cert("twin", "r", "ca", key="p256")          # the root's name, another key
        plain, bare = self.token(), self.token(certs=())
        for token, anchors, at, want in (
                (plain, ("root",), None, OK), (plain, ("other",), None, (NO, "path")),
                (plain, ("twin",), None, (NO, "path")),
                (plain, ("root",), self.now + 3 * DAY, (NO, "path")), (plain, ("root",), self.now - DAY, (NO, "path")),
                (plain, ("sub",), None, (NO, "path")), (bare, ("root",), None, (NO, "no_signer"))):
            self.assertEqual(self.check(token, anchors, at), want)
            self.assertEqual(self.by_ts(token, anchors, at), want == OK)
        self.assertEqual(self.check(plain, ("twin", "root")), OK)          # rule 3: the order of the anchors
        self.assertEqual(self.check(bare, untrusted=("tsa", "sub")), OK)
        self.assertEqual(self.check(bare, untrusted=("tsa",)), (NO, "path"))

    def test_a_certificate_that_is_not_an_authoritys(self):
        """no extendedKeyUsage timeStamping, critical and alone (RFC 3161 2.3): `cms` signs with it, no `ts` does"""
        token = self.token()
        self.cert("tsa", "t", "ca", "sub", key="p256")
        self.assertEqual(self.check(self.cms(token)), (NO, "path"))
        self.assertFalse(self.by_ts(self.cms(token)))

    def test_no_trust_comes_from_the_token(self):
        whole = self.token(certs=("sub", "root"))
        self.assertEqual(self.check(whole), OK)
        self.assertEqual(self.check(whole, None), (NO, "no_trust_anchor"))
        self.assertEqual(self.check(whole, ()), (NO, "no_trust_anchor"))
        self.assertEqual(T.token_check(b"no certificate", env=C.ENV, timeout=60)(whole, "sha256", IMPRINT, self.now),
                         (NO, "no_trust_anchor"))
        self.assertEqual(self.check(whole, None, untrusted=("root", "sub", "tsa")), (NO, "no_trust_anchor"))
        self.cert("other", "x", "ca", key="p256")
        self.assertEqual(self.check(whole, ("other",), untrusted=("root",)), (NO, "path"))

    def test_what_is_proven_false(self):
        """an octet of the TSTInfo or of the signature changed; without an anchor too"""
        token = self.token()
        self.assertEqual(self.check(token, imprint=b"\1" * 32), ("violated", "imprint"))
        self.assertEqual(self.check(token, name="sha3_256"), ("violated", "imprint"))
        for name in ("sha1", "md5", "SHA256", ""):                        # not one of HASHES: nothing was compared
            self.assertEqual(self.check(token, name=name), (NO, "not_read"), name)
        clock = token.index(b"\x18\x0f") + 15                             # a second of genTime
        for i in (clock, len(token) - 1):
            bad = token[:i] + bytes([token[i] ^ 1]) + token[i + 1:]
            for anchors in (("root",), None):
                self.assertEqual(self.check(bad, anchors), ("violated", "signature"), i)
            self.assertFalse(self.by_ts(bad))

    def test_octets_of_a_token(self):
        """no changed token is `verified`, but where the octet is under no signature: `ts -verify` decides those"""
        token = self.token()
        for i in range(0, len(token), 11):
            bad = token[:i] + bytes([token[i] ^ 0x01]) + token[i + 1:]
            if self.check(bad) == OK:
                self.assertTrue(self.by_ts(bad), i)

    def test_keys_and_digests(self):
        self.cert("old", "o", "tsa", "root", key="rsa1024")
        self.cert("k1", "k", "ca", "root", key="secp256k1")
        self.cert("under", "u", "tsa", "k1", key="p256")
        self.assertEqual(self.check(self.token("old", certs=("root",))), (NO, "key"))
        self.assertEqual(self.check(self.token("under", certs=("k1",))), (NO, "key"))
        self.assertEqual(self.check(self.token(), ("k1",)), (NO, "key"))
        # a weak key off the path is not why: beside the root, beside an anchor that is not the token's, in the token
        self.cert("other", "x", "ca", key="p256")
        self.assertEqual(self.check(self.token(), ("old", "root")), OK)
        self.assertEqual(self.check(self.token(), ("old", "other")), (NO, "path"))
        self.assertEqual(self.check(self.token(certs=("sub", "old")), ("other",)), (NO, "path"))
        self.assertEqual(self.check(self.token(), ("other",), untrusted=("k1",)), (NO, "path"))
        # a key that is more than weak stays the word, on the path or off it: openssl is not asked about it
        big = C._cert_der(C._spki("1.2.840.113549.1.1.1", C._rsa_key(0, 65537, C._rsa_n(8193)), C.NULL))
        self.put("big.crt", b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(big) + b"\n-----END CERTIFICATE-----\n")
        self.assertEqual(self.check(self.token(), ("other", "big")), (NO, "key"))
        sha1 = self.token(signed="sha1")
        if O.weak_token_signature(T.reply_of(sha1), at="2026-12-29"):      # some builds of openssl sign over another digest
            self.assertEqual(self.check(sha1), (NO, "signature_digest"))
            self.assertEqual(self.check(sha1, None), (NO, "signature_digest"))

    def cms(self, token, *options, cades=True):
        """the TSTInfo of `token` signed again by `openssl cms`, which does what `ts -reply` has no option for"""
        items = O._der_items
        signed = items(items(items(token)[0][1])[1][1])[0][1]
        info = items(items(items(signed)[2][1])[1][1])[0][1]
        out = self.p("again.der")
        self.do("cms", "-sign", "-binary", "-nodetach", *(["-cades"] if cades else []), "-md", "sha256", "-econtent_type",
                "1.2.840.113549.1.9.16.1.4", "-in", self.put("tst.der", info), "-signer", self.p("tsa.crt"), "-inkey",
                self.p("tsa.key"), "-certfile", self.p("sub.crt"), "-outform", "DER", "-out", out, *options)
        with open(out, "rb") as f:
            return f.read()

    def der(self, name):
        return base64.b64decode(b"".join(self.pem(name).split(b"-----")[2].split()))

    def test_the_tokens_ts_verify_does_not_read(self):
        """the three of rule 9, each good, then with an octet of its signature changed, then without its anchor"""
        self.cert("other", "x", "ca", key="p256")
        self.cert("tsa", "t", "tsa", "sub", key="rsa2048")
        token = self.token()
        self.assertEqual(self.check(self.cms(token)), OK)                  # as `ts` signs: the control
        self.assertTrue(self.by_ts(self.cms(token)))
        cases = {"pss": self.cms(token, "-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:digest")}
        # an OCSP response among the revocation data: crls [1], RFC 5652 10.2.1 and RFC 5940
        ocsp = tlv(0xA1, tlv(0xA1, tlv(0x06, bytes.fromhex("2b06010505071002")) + tlv(0x30, b"\x0a\x01\x06")))
        a, b = next((a, b) for a, b, v in walk(token) if token[a] == 0xA0 and self.der("tsa") in token[v:b]
                    and token[v:v + 8] in (self.der("tsa")[:8], self.der("sub")[:8]))
        cases["ocsp"] = replace(token, a, b, token[a:b] + ocsp)
        ski = "CA:FALSE\nsubjectKeyIdentifier = "
        self.put("ext.cnf", C.EXT.replace(ski + "none", ski + "hash").encode())
        self.cert("tsa", "t", "tsa", "sub", key="rsa2048")
        cases["keyid"] = self.cms(token, "-keyid")
        for name, one in cases.items():
            self.assertFalse(self.by_ts(one), name)
            self.assertEqual(self.check(one), OK, name)
            i = max(v for a, b, v in walk(one) if one[a] == 0x04 and b - v == 256) + 40
            self.assertEqual(self.check(one[:i] + bytes([one[i] ^ 1]) + one[i + 1:]), ("violated", "signature"), name)
            self.assertEqual(self.check(one, ("other",)), (NO, "path"), name)

    def again(self, token, change):
        """`token` with the fields of its TSTInfo changed by `change`, signed again by `openssl cms`"""
        items = O._der_items
        kind, content = items(items(token)[0][1])
        parts = items(items(content[1])[0][1])
        ctype, wrapped = items(parts[2][1])
        fields = change(items(items(items(wrapped[1])[0][1])[0][1]))
        info = tlv(0x30, b"".join(O._tlv(*f) for f in fields))
        parts[2] = (0x30, O._tlv(*ctype) + tlv(0xA0, tlv(0x04, info)))
        return self.cms(tlv(0x30, O._tlv(*kind) + tlv(0xA0, tlv(0x30, b"".join(O._tlv(*x) for x in parts)))))

    def test_the_certificates_named_after_the_signers(self):
        """signingCertificateV2 with more than the signer (`ess_cert_id_chain`): each one is a certificate of the path, as
        `ts -verify` asks. At 9a77fd5, 0.11.0 before its release, they were not read: one off the path was `verified`."""
        self.cert("other", "x", "ca", key="p256")
        chain = "ess_cert_id_chain = yes\n"
        on = self.token(certs=("sub", "root"), more=chain)
        self.assertEqual([len(ids) for _, ids in T._essids(T._read(on))], [3])
        off = self.token(certs=("sub", "other"), more=chain)                 # `other` is given, and no path needs it
        self.assertEqual([len(ids) for _, ids in T._essids(T._read(off))], [3])
        for token, want in ((on, OK), (off, (NO, "signer_attributes"))):
            self.assertEqual(self.check(token), want)
            self.assertEqual(self.by_ts(token), want == OK)
        self.assertEqual(self.check(self.token(certs=("sub",), more=chain)), OK)   # the root is not named
        # a certificate that is named and not given
        bare = self.token(certs=("sub", "other"), more=chain)
        a, b = next((a, b) for a, b, v in walk(bare) if bare[a] == 0xA0 and self.der("other") in bare[v:b]
                    and bare[v:v + 8] in (self.der("tsa")[:8], self.der("sub")[:8], self.der("other")[:8]))
        cut = replace(bare, a, b, tlv(0xA0, self.der("tsa") + self.der("sub")))
        self.assertEqual(self.check(cut), (NO, "signer_attributes"))
        self.assertEqual(self.check(cut, untrusted=("other",)), (NO, "signer_attributes"))
        # with rule 3 (the twin of the root's name is read first), the same answers
        self.cert("twin", "r", "ca", key="p256")
        self.assertEqual(self.check(on, ("twin", "root")), OK)
        self.assertEqual(self.check(off, ("twin", "root")), (NO, "signer_attributes"))
        # the path openssl builds ends at the root: taking the root away, the intermediate as an anchor is not asked again
        # (the root made again with its key is a path of rule 3 once the root is away, and not one openssl builds)
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p("root.key"), "-subj", "/CN=r", "-out",
                self.p("again.csr"))
        self.do("x509", "-req", "-in", self.p("again.csr"), "-signkey", self.p("root.key"), "-set_serial", "10", "-days",
                "3650", "-extfile", self.p("ext.cnf"), "-extensions", "ca", "-out", self.p("again.crt"))
        for anchors in (("sub", "root"), ("root", "twin", "again")):
            # openssl sorts the anchors by subject alone: which of `root` and `again` it takes is of the system's qsort
            orders = list(itertools.permutations(anchors))
            self.assertEqual({self.check(on, a) for a in orders}, {OK}, anchors)
            # one subject twice: by the order; else in every order
            self.assertTrue((any if "again" in anchors else all)(self.by_ts(on, a) for a in orders), anchors)
        with mock.patch.object(T, "_ders", side_effect=ValueError):   # a certificate that is not read is no path
            self.assertEqual(self.check(on), (NO, "signer_attributes"))

    def test_a_named_certificate_with_a_twin(self):
        """a second certificate of the intermediate (its name, its key) is another way up: the named one is still of a path.
        `ts -verify` answers for the path it builds first, so by the order of the two"""
        chain = "ess_cert_id_chain = yes\n"
        self.cert("tsa2", "t2", "tsa", "sub", key="p256")
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p("sub.key"), "-subj", "/CN=s", "-out",
                self.p("sub2.csr"))
        self.do("x509", "-req", "-in", self.p("sub2.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("root.key"),
                "-set_serial", "77", "-days", "3650", "-extfile", self.p("ext.cnf"), "-extensions", "ca", "-out",
                self.p("sub2.crt"))
        for named, twin in (("sub", "sub2"), ("sub2", "sub")):
            token = self.token(certs=(named, "root"), more=chain)
            self.assertEqual(self.check(token), OK)
            self.assertEqual(self.check(token, untrusted=(twin,)), OK)          # 29dfa79: signer_attributes
        no = (NO, "signer_attributes")
        # an intermediate that is an anchor too: the path that ends in it, and the longer one through it
        up = self.token(certs=("sub", "root"), more=chain)
        for a in itertools.permutations(("root", "sub")):
            for token in (up, self.token(certs=("sub",), more=chain)):
                self.assertTrue(self.by_ts(token, a))
                self.assertEqual(self.check(token, a), OK)
        # for a work whose paths may end in an intermediate: the anchors are the named one and its twin, the token has the
        # named root, and the twin takes nothing away
        def stands(tops, below):
            files = [self.put(n, b"".join(T._pem(c) for c in certs)) for n, certs in (("a.pem", tops), ("b.pem", below))]
            return C.run(["verify", "-partial_chain", "-CAfile", files[0], *(["-untrusted", files[1]] if below else []),
                          self.p("tsa.crt")]).returncode == 0
        tsa, sub, root = (self.der(c) for c in ("tsa", "sub", "root"))
        for a in itertools.permutations((sub, self.der("sub2"))):
            for others in itertools.permutations((tsa, sub, root)):
                self.assertIsNone(T.token_problem(up, tsa, a, others, stands))
        both = self.token(certs=("sub", "sub2"), more=chain)                    # no path holds the two
        self.assertFalse(self.by_ts(both))
        # the root's key certified by another root: the same answer in every order of the anchors and of the certificates
        self.cert("other", "x", "ca", key="p256")
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p("root.key"), "-subj", "/CN=r", "-out",
                self.p("c.csr"))
        self.do("x509", "-req", "-in", self.p("c.csr"), "-CA", self.p("other.crt"), "-CAkey", self.p("other.key"),
                "-set_serial", "78", "-days", "3650", "-extfile", self.p("ext.cnf"), "-extensions", "ca", "-out",
                self.p("cross.crt"))
        cross, strange = (self.token(certs=c, more=chain) for c in (("sub", "cross"), ("sub", "tsa2")))
        for token, anchors, want in (
                (both, ("root",), no), (cross, ("other",), OK), (cross, ("root", "other"), OK), (cross, ("root",), no),
                (strange, ("root", "other"), no), (self.token(certs=("sub",), more=chain), ("root", "other"), OK)):
            for a in itertools.permutations(anchors):
                for u in itertools.permutations(("sub", "sub2", "cross")):
                    self.assertEqual(self.check(token, a, untrusted=u), want, (a, u))

    def test_the_names_limit_the_path(self):
        """rule 10, the second half: when more than the signer is named, every issuer that is no anchor is. `ts -verify` does
        not ask it: the one point where rule 10 refuses a token both versions of openssl take"""
        self.cert("low", "l", "ca", "sub", key="p256", days="3650")
        self.cert("tsa3", "t3", "tsa", "low", key="p256")
        chain = "ess_cert_id_chain = yes\n"
        for named, want in ((("low", "sub", "root"), OK), (("sub", "low"), OK), (("low",), (NO, "signer_attributes")),
                            (("sub",), (NO, "signer_attributes")), (("root",), (NO, "signer_attributes"))):
            token = self.token("tsa3", certs=named, more=chain)
            self.assertEqual(self.check(token, untrusted=("low", "sub")), want, named)
            with mock.patch.object(T, "_limited", lambda ids, others: list(others)):    # without this half
                self.assertEqual(self.check(token, untrusted=("low", "sub")), OK, named)
            ca, below = self.put("a.pem", self.pem("root")), self.put("b.pem", self.pem("low") + self.pem("sub"))
            self.assertEqual(C.run(["ts", "-verify", *O.CHAIN, "-digest", IMPRINT.hex(), "-token_in", "-in",
                                    self.put("t.tst", token), "-CAfile", ca, "-untrusted", below, "-attime",
                                    str(self.now)]).returncode, 0, named)

    def test_token_problem(self):
        """rule 10 by itself, for a work with its own path: each fault alone, and every two and three of them"""
        self.cert("other", "x", "ca", key="p256")
        path = [self.der(c) for c in ("tsa", "sub", "root")]

        def whole(tops, below):
            return path[2] in tops and path[1] in below

        def problem(token, given, stands):
            return T.token_problem(token, path[0], given, [], stands)
        chain = "ess_cert_id_chain = yes\n"
        on, off = (self.token(certs=("sub", c), more=chain) for c in ("root", "other"))
        critical = (0xA1, tlv(0x30, tlv(0x06, b"\x2a\x03") + b"\x01\x01\xff" + tlv(0x04, b"\x05\x00")))
        faults = {"gen_time": lambda f: f[:4] + [(0x18, f[4][1][:12] + b"Z")] + f[5:],
                  "critical_extension": lambda f: f + [critical]}
        for time_ in (False, True):
            for ext in (False, True):
                for named in (False, True):
                    def change(f, on=(time_, ext)):
                        for use, fault in zip(on, faults.values()):
                            f = fault(f) if use else f
                        return f
                    parts = T._read(off if named else on)
                    token = off if named else on
                    if time_ or ext:   # the signature is not looked at here: the TSTInfo is changed in its place
                        was, now = (tlv(0x30, b"".join(O._tlv(*f) for f in g)) for g in (parts.tst, change(parts.tst)))
                        a, b = next((a, b) for a, b, v in walk(token) if token[a] == 0x04 and token[v:b] == was)
                        token = replace(token, a, b, tlv(0x04, now))
                    want = ("gen_time" if time_ else "critical_extension" if ext else "named_certificate" if named else None)
                    case = (time_, ext, named)
                    for more in ([], [self.der("other")]):
                        self.assertEqual(T.token_problem(token, path[0], path[2:], path[:2] + more, whole), want, case)
                    self.assertEqual(problem(token, path[1:], whole), want, case)
        self.assertEqual(problem(on, path[1:2], lambda tops, below: True), "named_certificate")   # no root here
        self.assertEqual(problem(on, path, lambda tops, below: False), "named_certificate")
        self.assertIsNone(T.token_problem(on, path[0], [b"\x30\x00", path[2]], path[:2], whole))   # not read: not named
        # for a work whose paths may end in an intermediate that is an anchor: the longer path is the one all named
        def early(tops, below):
            return path[1] in tops or whole(tops, below)
        self.assertIsNone(problem(on, path[1:], early))
        self.assertIsNone(problem(on, path[:0:-1], early))
        self.assertEqual(problem(on, path[1:2], early), "named_certificate")
        self.assertEqual(problem(b"x", path, whole), "not_read")
        alone = self.token(certs=())
        self.assertIsNone(problem(alone, [], lambda tops, below: False))     # the signer alone: no path is asked
        self.assertEqual(T.token_problem(alone, path[1], [], [], whole), "named_certificate")   # another signer
        self.assertEqual(problem(self.cms(on, cades=False), path, whole), "named_certificate")
        many = T._read(on)
        ids = many.attributes[T._ESS_V2][0]
        with mock.patch.object(T, "MAX_NAMED", 1):
            self.assertEqual(problem(on, path, whole), "named_certificate")
        with mock.patch.object(T, "_read", return_value=many._replace(attributes={T._ESS_V2: [ids, ids]})):
            self.assertEqual(problem(on, path, whole), "named_certificate")
        # the two attributes: one that names the signer alone limits nothing, and each other one limits the path by itself
        def v1(*certs):
            return [[(0x30, tlv(0x30, b"".join(tlv(0x30, tlv(0x04, hashlib.sha1(c, usedforsecurity=False).digest()))
                                               for c in certs)))]]
        for named, want in (((path[0],), None), (path, None), (path[:2], None), ((path[0], path[2]), "named_certificate"),
                            ((path[1],), "named_certificate")):
            both = many._replace(attributes={T._ESS_V2: [ids], T._ESS: v1(*named)})
            with mock.patch.object(T, "_read", return_value=both):
                self.assertEqual(T.token_problem(on, path[0], path[2:], path[:2], whole), want)
        # an anchor below the top: what is named above it is no part of the path used, and has to go on from it
        NAMED = "named_certificate"

        def chain_to(tops, below):   # a work whose paths may end anywhere, also in the signer
            return path[0] in tops or path[1] in tops or path[2] in tops and path[1] in below
        for anchors, others, want in (((path[1],), path, None), ((path[0],), path, None), ((path[1],), path[:2], NAMED),
                                      ((path[0],), path[:2], NAMED), ((), path, NAMED)):
            self.assertEqual(T.token_problem(on, path[0], anchors, others, chain_to), want)
            self.assertEqual(T.token_problem(off, path[0], anchors, [*others, self.der("other")], chain_to), NAMED)
        gap = self.token(certs=("root",), more=chain)      # the intermediate is not named: only an anchor may be left out
        self.assertIsNone(T.token_problem(gap, path[0], path[1:2], path, chain_to))
        self.assertEqual(T.token_problem(gap, path[0], path[:1], path, chain_to), NAMED)
        for anchors in itertools.permutations(path[1:3]):   # the named root is an anchor too: it takes nothing away
            self.assertIsNone(T.token_problem(gap, path[0], anchors, path, chain_to))
        # the limit is on the identifiers: the same issuer nine times is refused, eight times it is not
        for times, want in ((8, None), (9, "named_certificate")):
            again = many._replace(attributes={T._ESS: v1(path[0], *[path[1]] * times)})
            with mock.patch.object(T, "_read", return_value=again):
                self.assertEqual(T.token_problem(on, path[0], path[2:], path[:2], whole), want, times)
        # a certificate of version 1 has no [0] before its serial number
        (_, cert), = O._der_items(path[1])
        (_, tbs), *rest = O._der_items(cert)
        old = tlv(0x30, tlv(0x30, b"".join(O._tlv(*x) for x in O._der_items(tbs)[1:])) + b"".join(O._tlv(*x) for x in rest))
        self.assertEqual(T._subject(old), T._subject(path[1]))
        self.assertIsNotNone(T._subject(old))
        self.assertEqual(set(T.PROBLEMS), {"not_read", "gen_time", "critical_extension", "named_certificate"})

    def test_an_accuracy_out_of_form_is_not_of_rule_10(self):
        token = self.again(self.token(), lambda f: f[:5] + [(0x30, tlv(0x80, b"\0"))] + [x for x in f[5:] if x[0] != 0x30])
        self.assertIsNone(T.token_problem(token, self.der("tsa"), [], [], lambda tops, below: True))
        self.assertEqual(self.check(token), (NO, "not_read"))

    def test_the_time_and_the_extensions_of_a_token(self):
        """genTime in the form of RFC 3161 2.4.2 (OpenSSL 3 takes one without seconds, OpenSSL 4 does not); a critical
        extension of the TSTInfo is a refusal (rule 10)"""
        token = self.token()
        self.assertEqual(self.check(self.again(token, lambda f: f)), OK)   # the control: signed again as it is

        def ext(kind, *critical):
            return lambda f: f + [(0xA1, tlv(0x30, tlv(0x06, kind) + b"".join(critical) + tlv(0x04, b"\x05\x00")))]
        true = b"\x01\x01\xff"
        for change, want in (
                (lambda f: f[:4] + [(0x18, f[4][1][:12] + b"Z")] + f[5:], (NO, "not_read")),
                (lambda f: f[:4] + [(0x18, f[4][1][:14] + b"+0100")] + f[5:], (NO, "not_read")),
                (lambda f: f[:4] + [(0x18, f[4][1][:14] + b".5Z")] + f[5:], OK),
                (ext(b"\x2a\x03"), OK), (ext(b"\x2a\x03", true), (NO, "not_read")),
                (lambda f: f[:5], OK), (lambda f: ext(b"\x2a\x03", true)(f[:5]), (NO, "not_read")),   # right after genTime
                (lambda f: f + [(0xA1, tlv(0x30, true + tlv(0x04, b"")))], (NO, "not_read"))):
            self.assertEqual(self.check(self.again(token, change)), want)

    def test_an_extension_of_a_token(self):
        """rule 10: `critical` left out or FALSE is taken, TRUE is `critical_extension`, any other form is `not_read`; the
        same for qcStatements, which ETSI EN 319 422 V1.1.1 9.1 says is not to be marked critical, and one not known"""
        token, false, true, value = self.token(), b"\x01\x01\x00", b"\x01\x01\xff", tlv(0x04, b"\x05\x00")
        for oid in (tlv(0x06, bytes.fromhex("2b06010505070103")), tlv(0x06, b"\x2a\x03")):
            for member, want in (
                    (oid + value, None), (oid + false + value, None), (oid + true + value, "critical_extension"),
                    # an INTEGER, a BOOLEAN of no octet, of two, of another value
                    (oid + b"\x02\x01\xff" + value, "not_read"), (oid + b"\x01\x00" + value, "not_read"),
                    (oid + b"\x01\x02\xff\xff" + value, "not_read"), (oid + b"\x01\x01\x01" + value, "not_read"),
                    (oid + false + false + value, "not_read"), (oid + true + true + value, "not_read"),
                    (oid + true, "not_read"), (oid, "not_read"), (true + value, "not_read"),
                    (oid + tlv(0x0c, b"x"), "not_read"), (oid + true + tlv(0x0c, b"x"), "not_read"),
                    (tlv(0x0c, oid[2:]) + value, "not_read")):   # the octets of the identifier, in another type
                with self.subTest(member.hex()):
                    changed = self.again(token, lambda f: f + [(0xA1, tlv(0x30, member))])
                    self.assertEqual(T.token_problem(changed, self.der("tsa"), [], [], lambda tops, below: True), want)
                    self.assertEqual(self.check(changed), (NO, "not_read") if want else OK)
                    second = self.again(token, lambda f: f + [(0xA1, tlv(0x30, oid + value) + tlv(0x30, member))])
                    self.assertEqual(T.token_problem(second, self.der("tsa"), [], [], lambda tops, below: True), want)

    def test_the_members_of_the_tstinfo_nothing_else_reads(self):
        """policy, serialNumber, ordering, nonce and the extnID of an extension are DER, else `not_read`: `cms -verify`
        takes the TSTInfo as octets. `ts -verify` refuses them too; OpenSSL 3.0.22 takes a BOOLEAN of one octet 01, an
        identifier of 129 octets and a negative serialNumber"""
        token = self.token()
        self.assertEqual([t for t, _ in O._tst_fields(T.reply_of(token))], [0x02, 0x06, 0x30, 0x02, 0x18, 0x02])   # a nonce

        def at(i, tag, v):
            return lambda f: f[:i] + [(tag, v)] + f[i + 1:]

        def ext(kind):
            return lambda f: f + [(0xA1, tlv(0x30, tlv(0x06, kind) + tlv(0x04, b"\x05\x00")))]

        def order(v):
            return lambda f: f[:5] + [(0x01, v)] + f[5:]
        for change, ours, theirs in (
                (lambda f: f, True, True),
                (at(1, 0x06, b""), False, False), (at(1, 0x06, b"\x2a\x83"), False, False),
                (at(1, 0x06, b"\x2a\x80\x03"), False, False), (at(1, 0x06, b"\x2a" * 129), False, None),   # OID_OCTETS
                (at(3, 0x02, b""), False, False), (at(3, 0x02, b"\x00\x01"), False, False),
                (at(3, 0x02, b"\xff\x80"), False, False), (at(3, 0x02, b"\x00\x80"), True, True),
                (at(3, 0x02, b"\xff\x7f"), True, None), (at(3, 0x02, b"\x00"), True, True),
                (at(3, 0x02, b"\xff"), True, None),
                (at(5, 0x02, b""), False, False), (at(5, 0x02, b"\x00\x01"), False, False),
                (at(5, 0x02, b"\xff\xff"), False, False), (at(5, 0x02, b"\x01\x00"), True, True),
                (order(b"\x00"), True, True), (order(b"\xff"), True, True), (order(b""), False, False),
                (order(b"\xff\xff"), False, False), (order(b"\x01"), False, None),
                (ext(b"\x2a\x03"), True, True), (ext(b""), False, False), (ext(b"\x2a\x83"), False, False),
                (ext(b"\x2a\x80\x03"), False, False)):
            changed = self.again(token, change)
            with self.subTest(O._tst_fields(T.reply_of(changed))[1:]):
                self.assertEqual(self.check(changed), OK if ours else (NO, "not_read"))
                self.assertEqual(T.token_problem(changed, self.der("tsa"), [], [], lambda tops, below: True),
                                 None if ours else "not_read")
                if theirs is not None:   # None: taken by 3.0.22, and not asked of every openssl
                    self.assertEqual(self.by_ts(changed), theirs)

    def test_the_signed_attributes(self):
        """what `ts -verify` reads and `cms -verify` does not"""
        token = self.token(more="tsa_name = yes\n")
        parts, der = T._read(token), self.der("tsa")
        self.assertIsNone(T._signer_problem(parts, der))
        self.assertEqual(self.check(token), OK)
        self.assertTrue(self.by_ts(token))
        self.assertEqual(T._signer_problem(parts, self.der("sub")), "signer_attributes")
        without = self.cms(token, cades=False)
        self.assertFalse(self.by_ts(without))
        self.assertEqual(self.check(without), (NO, "signer_attributes"))
        attrs = parts.attributes
        ess = attrs[T._ESS_V2]
        for changed in ({T._CONTENT_TYPE: []}, {T._CONTENT_TYPE: attrs[T._CONTENT_TYPE] * 2},
                        {T._CONTENT_TYPE: [[(0x06, b"\x2a\x03")]]}, {T._ESS_V2: []}, {T._ESS_V2: ess * 2}):
            self.assertEqual(T._signer_problem(parts._replace(attributes={**attrs, **changed}), der), "signer_attributes")

        def ids(*parts_of_id):   # an attribute signingCertificateV2, or V1, of one identifier
            return [[(0x30, tlv(0x30, tlv(0x30, b"".join(parts_of_id))))]]
        tbs = O._der_items(O._der_items(O._der_items(der)[0][1])[0][1])
        serial, issuer = O._tlv(*tbs[1]), tlv(0x30, tlv(0xA4, O._tlv(*tbs[3])))
        v1, v2 = tlv(0x04, hashlib.sha1(der, usedforsecurity=False).digest()), tlv(0x04, hashlib.sha256(der).digest())
        sha512 = tlv(0x30, tlv(0x06, bytes.fromhex("608648016503040203"))) + tlv(0x04, hashlib.sha512(der).digest())
        no = "signer_attributes"
        for more, want in (
                ({T._ESS: ids(v1)}, None), ({T._ESS: ids(v2)}, no), ({T._ESS_V2: ids(v2)}, None), ({T._ESS_V2: ids(v1)}, no),
                ({T._ESS: ids(sha512)}, no), ({T._ESS_V2: ids(tlv(0x30, tlv(0x06, b"\x2a\x03")) + v2)}, no),
                ({T._ESS_V2: ids(v2, tlv(0x30, issuer + serial), b"\x05\x00")}, no),
                ({T._ESS_V2: ids(sha512)}, None), ({T._ESS_V2: ids(sha512[:-1] + bytes([sha512[-1] ^ 1]))}, no),
                ({T._ESS_V2: ids(v2, tlv(0x30, issuer + serial))}, None),
                ({T._ESS_V2: ids(v2, tlv(0x30, issuer + b"\x02\x01\x01"))}, no),
                ({T._ESS_V2: ids(v2, tlv(0x30, tlv(0x30, tlv(0xA4, O._tlv(*tbs[5]))) + serial))}, no),
                ({T._ESS_V2: ids(v2), T._ESS: ids(v2)}, no), ({T._ESS_V2: ids(v2), T._ESS: ids(v1)}, None),
                ({T._ESS_V2: [[(0x30, tlv(0x30, tlv(0x30, v2) * 9))]]}, None),
                ({T._ESS_V2: [[(0x30, tlv(0x30, tlv(0x30, v2) * 10))]]}, no)):
            changed = {**{k: v for k, v in attrs.items() if k != T._ESS_V2}, **more}
            self.assertEqual(T._signer_problem(parts._replace(attributes=changed), der), want, more)
        # the field tsa: the subject, two names compared as openssl does; the name of another
        name = O._tlv(*tbs[5])
        self.assertIn(b"\x0c\x01t", name)
        for one, want in ((tlv(0xA4, name), None), (tlv(0xA4, name.replace(b"\x0c\x01t", b"\x13\x01T")), None),
                          (tlv(0xA4, name.replace(b"\x0c\x01t", b"\x0c\x01u")), "tsa_name"), (tlv(0x82, b"t"), "tsa_name")):
            tst = parts.tst[:5] + [(0xA0, one)]
            self.assertEqual(T._signer_problem(parts._replace(tst=tst), der), want, one)
        # a name of its subjectAltName; the certificate is made here, so its hash is written in the attribute
        two = tlv(0x82, b"t") + tlv(0xA4, tlv(0x30, b""))
        alt = tlv(0x30, tlv(0x06, bytes.fromhex("551d11")) + tlv(0x04, tlv(0x30, two)))
        other = tlv(0x30, tlv(0x06, bytes.fromhex("551d12")) + tlv(0x04, tlv(0x30, tlv(0x82, b"v"))))
        cert = tlv(0x30, tlv(0x30, b"".join(O._tlv(*x) for x in tbs[:7]) + tlv(0xA3, tlv(0x30, other + alt))))
        v2 = tlv(0x04, hashlib.sha256(cert).digest())
        for one, want in ((tlv(0x82, b"t"), None), (tlv(0xA4, tlv(0x30, b"")), None), (tlv(0xA4, name), None),
                          (tlv(0x82, b"u"), "tsa_name"), (tlv(0x82, b"v"), "tsa_name"), (tlv(0x81, b"t"), "tsa_name")):
            changed = parts._replace(tst=parts.tst[:5] + [(0xA0, one)], attributes={**attrs, T._ESS_V2: ids(v2)})
            self.assertEqual(T._signer_problem(changed, cert), want, one)

    def test_a_weak_signature_digest_and_the_files_left(self):
        """openssl 3 and later may refuse to sign with SHA-1: the answer of rule 5 is given here"""
        token, real, seen = self.token(), T.private_tmpdir, []

        def folder(prefix):
            seen.append(real(prefix))
            return seen[-1]
        with mock.patch.object(O, "weak_token_signature", return_value="sha1"), \
                mock.patch.object(T, "private_tmpdir", side_effect=folder):
            self.assertEqual(self.check(token), (NO, "signature_digest"))
        self.assertEqual([os.path.exists(f) for f in seen], [False])
        self.assertEqual([T.day_of(s) for s in (0, 86399, 86400, 951782400)],
                         ["1970-01-01", "1970-01-01", "1970-01-02", "2000-02-29"])

    def test_the_form_of_a_token(self):
        """one SignerInfo with signed attributes, and nothing else than RFC 5652 has; the certificate elements reordered or
        of another kind are left to openssl"""
        token = self.token()
        self.assertEqual(self.check(token), OK)
        items = O._der_items
        signed = items(items(items(token)[0][1])[1][1])[0][1]
        parts = [O._tlv(*x) for x in items(signed)]
        info = [O._tlv(*x) for x in items(items(items(signed)[-1][1])[0][1])]
        self.assertEqual((len(parts), len(info)), (5, 6))

        def made(parts):
            return tlv(0x30, tlv(0x06, bytes.fromhex("2a864886f70d010702")) + tlv(0xA0, tlv(0x30, b"".join(parts))))

        def signer(info, more=b""):
            return made(parts[:-1] + [tlv(0x31, tlv(0x30, b"".join(info)) + more)])
        self.assertEqual(self.check(made(parts)), OK)
        self.assertEqual(self.check(signer(info + [tlv(0xA1, tlv(0x30, b"\x06\x01\x2a" + tlv(0x31, b"\x05\x00")))])), OK)
        bad = [made(p) for p in (parts[:-1], parts + [parts[-1]], parts[:3] + [tlv(0xA2, b"")] + parts[3:],
                                 parts[:4] + [parts[3], parts[4]], parts[:-1] + [tlv(0x31, b"")])]
        bad += [signer(i) for i in (info[:3] + info[4:], info[1:], info[:1] + [tlv(0x31, b"")] + info[2:], info[:-1],
                                    info + [tlv(0xA2, b"")], info + [tlv(0xA1, b"")] * 2, [info[1], *info[1:]],
                                    info[:3] + [tlv(0xA0, tlv(0x30, tlv(0x04, b"\x2a") + tlv(0x31, b"")))] + info[4:],
                                    info[:3] + [tlv(0xA0, tlv(0x30, b"\x06\x01\x2a" + tlv(0x30, b"")))] + info[4:])]
        bad.append(signer(info, tlv(0x30, b"".join(info))))
        for k, one in enumerate(bad):
            self.assertEqual(self.check(one), (NO, "not_read"), k)

    def test_two_names(self):
        """compared as openssl's X509_NAME_cmp: the string types of X.520, white space, ASCII case; RDNs in their order"""
        def name(*rdns):
            sets = [b"".join(tlv(0x30, tlv(0x06, k) + tlv(t, v)) for k, t, v in r) for r in rdns]
            return tlv(0x30, b"".join(tlv(0x31, s) for s in sets))
        cn, o = b"\x55\x04\x03", b"\x55\x04\x0a"
        same = [name([(cn, t, v)]) for t, v in (
            (0x0C, b"Ab c"), (0x13, b"aB C"), (0x14, b"ab c"), (0x16, b" ab  c "), (0x1A, b"ab\tc"),
            (0x1E, "ab c".encode("utf-16-be")), (0x1C, "ab c".encode("utf-32-be")))]
        self.assertEqual({T._canonical_name(n) for n in same}, {T._canonical_name(same[0])})
        for other in (name([(cn, 0x0C, b"abc")]), name([(o, 0x0C, b"ab c")]), name([(cn, 0x04, b"ab c")]), name(),
                      name([(cn, 0x0C, b"ab c")], [(cn, 0x0C, b"ab c")])):
            self.assertNotEqual(T._canonical_name(other), T._canonical_name(same[0]))
        self.assertNotEqual(T._canonical_name(name([(cn, 0x0C, "\u00c9".encode())])),
                            T._canonical_name(name([(cn, 0x0C, "\u00e9".encode())])))   # only ASCII letters fold
        a, b = (cn, 0x0C, b"x"), (o, 0x0C, b"y")
        self.assertEqual(T._canonical_name(name([a, b])), T._canonical_name(name([b, a])))
        self.assertNotEqual(T._canonical_name(name([a], [b])), T._canonical_name(name([b], [a])))

    def test_the_token_of_a_reply(self):
        token = self.token()
        self.assertEqual(T.token_of(T.reply_of(token)), token)
        for status, more, reason in ((b"\1", token, None), (b"\2", token, "no_token"), (b"\0", b"", "no_token"),
                                     (b"\0", token + token, "not_read"), (b"\0", b"\x30\x00", "not_read")):
            reply = tlv(0x30, tlv(0x30, tlv(0x02, status)) + more)
            if reason is None:
                self.assertEqual(T.token_of(reply), token)
                continue
            with self.assertRaises(O.TokenTimeRefused) as c:
                T.token_of(reply)
            self.assertEqual(c.exception.reason, reason)

    def test_not_run(self):
        token, real = self.token(), O.run_openssl
        for reason in O.NOT_RUN:
            with mock.patch.object(O, "run_openssl", side_effect=O.NotRun(reason, "x")):
                self.assertEqual(self.check(token), (NO, "not_run"))

        def but_verify(args, **more):
            if args[0] == "verify":
                raise O.NotRun("timeout", "x")
            return real(args, **more)
        with mock.patch.object(O, "run_openssl", side_effect=but_verify):
            self.assertEqual(self.check(token), (NO, "not_run"))
        with mock.patch.object(O, "run_openssl", return_value=subprocess.CompletedProcess([], 0, b"", b"")):
            self.assertEqual(self.check(token), (NO, "signature_not_checked"))
        # a library that refuses to compute ends in the same words as a false signature
        false = b"1:error:x:CMS routines:CMS_SignerInfo_verify:verification failure:f.c:1:\n"
        for said, want in ((false, ("violated", "signature")),
                           (b"1:error:x:EVP:do_sigver_init:invalid digest:f.c:1:\n" + false, (NO, "signature_not_checked")),
                           (b"1:error:x:signer certificate not found:f\n", (NO, "no_signer")),
                           (b"", (NO, "signature_not_checked"))):
            with mock.patch.object(O, "run_openssl", return_value=subprocess.CompletedProcess([], 4, b"", said)):
                self.assertEqual(self.check(token), want, said)
        for bad in (b"", b"\x30\x00", token[:-1], token + b"\0"):
            self.assertEqual(self.check(bad), (NO, "not_read"))


@unittest.skipUnless(OPENSSL3, "the options of rule 2 need OpenSSL 3")
class RealRecord(Tokens):
    def test_a_renewal_outlives_the_first_authority(self):
        """the first TSA's certificate ends in 2 days, the second's in 10 years: with a renewal the record is verified in 5
        years, without it on the day alone"""
        self.cert("long", "l", "tsa", "root", key="p384", days="3650")
        objects = [E.digest_of_bytes(b"a"), E.digest_of_bytes(b"b")]
        check = T.token_check(self.pem("root"), env=C.ENV, timeout=60)

        def add(der, name, by):
            got, imprint = E.next_imprint(der, objects, name)
            return E.append_stamp(der, objects, name, self.token(by, imprint, got))
        one = add(None, "sha256", "tsa")
        later = self.now + 5 * 365 * DAY
        ask = {n: E.verify_record(d, objects, check, at) for n, d, at in (
            ("now", one, self.now), ("later", one, later), ("stamp", add(one, None, "long"), later),
            ("tree", add(one, "sha512", "long"), later), ("both", add(add(one, None, "long"), "sha512", "long"), later))}
        self.assertEqual({n: a["outcome"] for n, a in ask.items()},
                         {"now": "verified", "later": NO, "stamp": "verified", "tree": "verified", "both": "verified"})
        self.assertEqual(ask["later"]["missing"], [("token", "chain[0].stamp[0]", "path")])
        blind = E.verify_record(one, objects, T.token_check(None, env=C.ENV, timeout=60), self.now)
        self.assertEqual((blind["outcome"], blind["missing"]), (NO, [("token", "chain[0].stamp[0]", "no_trust_anchor")]))


if __name__ == "__main__":
    unittest.main()
