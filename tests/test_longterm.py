# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "A window of time and its renewal" (omega-renewal/1).

The time-stamps of the generated cases come from an authority written here (an HMAC over what it stamps): the rule
under test is the chain, the years and the closed form, not RFC 3161. `RealTokens` makes RFC 3161 tokens with the
openssl of the system and verifies them with `openssl ts -verify`."""
import base64
import calendar
import copy
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import tempfile
import unittest

import _common  # noqa: F401
from nucleo import longterm as L
from nucleo import openssl as O
from nucleo import registry as R

KEY = b"a key of this test"
DATA = b"the data kept for twenty years"


def at(year, month=6, day=1):
    return calendar.timegm((year, month, day, 12, 0, 0))


def stamp(imprint, when, algs=("RS256",), kind="rfc3161", hash_name="sha256", key=KEY):
    body = json.dumps([kind, hash_name, imprint.hex(), when, list(algs)]).encode()
    return body + b"|" + hmac.new(key, body, hashlib.sha256).hexdigest().encode()


def check_stamp(kind, token, hash_name, imprint):
    body, _, mac = token.rpartition(b"|")
    if not hmac.compare_digest(mac, hmac.new(KEY, body, hashlib.sha256).hexdigest().encode()):
        return None
    k, h, imp, when, algs = json.loads(body)
    if (k, h, imp) != (kind, hash_name, imprint.hex()):
        return None
    return when, tuple(algs)


def build(steps, data=DATA, registry=R.DEFAULT):
    """steps: (hash name, year, algorithms) for each link."""
    text = None
    of = L.digest_of_bytes(data, registry)
    for name, year, algs in steps:
        imprint = L.next_imprint(text, of, name, registry)
        text = L.append_link(text, name, "rfc3161", stamp(imprint, at(year), algs, hash_name=name), registry)
    return text


def verify(text, now_year, data=DATA, registry=R.DEFAULT, check=check_stamp):
    return L.verify_renewal(text, L.digest_of_bytes(data, registry), check, at(now_year, 12, 31), registry)


def refused(test, reason, f, *a, **k):
    with test.assertRaises(L.RenewalRefused) as c:
        f(*a, **k)
    test.assertEqual(c.exception.reason, reason, str(c.exception))
    return c.exception


class Window(unittest.TestCase):
    def test_a_window(self):
        self.assertEqual(L.time_window(10, 25), {"not_before": 10, "not_after": 25, "width": 15})
        self.assertEqual(L.time_window(7, 7)["width"], 0)
        self.assertEqual(L.time_window(0, L.MAX_TIME)["width"], L.MAX_TIME)

    def test_what_is_not_a_window(self):
        refused(self, "empty_window", L.time_window, 26, 25)
        for bad in (-1, L.MAX_TIME + 1, 1.0, "1", None, True, b"1"):
            refused(self, "time", L.time_window, bad, 5)
            refused(self, "time", L.time_window, 5, bad)


class Renewal(unittest.TestCase):
    def test_one_classical_stamp_holds_to_2035_and_not_after(self):
        text = build([("sha256", 2026, ("RS256",))])
        got = verify(text, 2030)
        self.assertEqual(got, {"not_after": at(2026), "links": 1, "last_stamp": at(2026), "renew_by": 2035,
                               "deprecated": []})
        self.assertEqual(verify(text, 2031)["deprecated"], ["RS256"])
        self.assertEqual(verify(text, 2035)["deprecated"], ["RS256"])
        refused(self, "expired", verify, text, 2036)
        refused(self, "expired", verify, text, 2046)

    def test_renewed_in_time_it_holds_to_2046(self):
        text = build([("sha256", 2026, ("RS256", "RS256")), ("sha512", 2034, ("ML-DSA-65",))])
        got = verify(text, 2046)
        self.assertEqual(got, {"not_after": at(2026), "links": 2, "last_stamp": at(2034), "renew_by": None,
                               "deprecated": []})
        three = build([("sha256", 2026, ("ES384",)), ("sha3_384", 2035, ("MLDSA65-ECDSA-P384-SHA512",)),
                       ("sha3_512", 2045, ("SLH-DSA-SHA2-128s", "ML-DSA-87"))])
        self.assertEqual(verify(three, 2046)["links"], 3)

    def test_renewed_too_late_is_refused_whatever_comes_after(self):
        text = build([("sha256", 2026, ("RS256",)), ("sha512", 2036, ("ML-DSA-65",))])
        refused(self, "renewed_too_late", verify, text, 2046)
        text = build([("sha256", 2026, ("ML-DSA-65", "Ed25519")), ("sha512", 2040, ("ML-DSA-65",))])
        refused(self, "renewed_too_late", verify, text, 2046)       # one certificate of the path is enough
        text = build([("sha256", 2026, ("RS256",)), ("sha512", 2030, ("ES256",)), ("sha512", 2040, ("ML-DSA-65",))])
        e = refused(self, "renewed_too_late", verify, text, 2046)
        self.assertIn("links[1]", str(e))

    def test_the_last_classical_link_expires(self):
        text = build([("sha256", 2026, ("RS256",)), ("sha512", 2033, ("ES384",))])
        self.assertEqual(verify(text, 2035)["renew_by"], 2035)
        refused(self, "expired", verify, text, 2036)

    def test_order_and_future(self):
        text = build([("sha256", 2030, ("ML-DSA-65",)), ("sha384", 2029, ("ML-DSA-65",))])
        refused(self, "order", verify, text, 2046)
        text = build([("sha256", 2030, ("ML-DSA-65",))])
        refused(self, "future", verify, text, 2029)
        same = build([("sha256", 2030, ("ML-DSA-65",)), ("sha512", 2030, ("ML-DSA-65",))])
        self.assertEqual(verify(same, 2030)["links"], 2)

    def test_other_data_another_token_another_place(self):
        text = build([("sha256", 2026, ("RS256",)), ("sha512", 2034, ("ML-DSA-65",))])
        refused(self, "bad_stamp", verify, text, 2046, data=DATA + b"!")
        doc = json.loads(text)
        doc["links"].reverse()
        refused(self, "bad_stamp", verify, json.dumps(doc), 2046)
        doc = json.loads(text)
        del doc["links"][0]                                           # the second link alone covers the first
        refused(self, "bad_stamp", verify, json.dumps(doc), 2046)
        doc = json.loads(text)
        doc["links"][0]["hash"] = "sha384"
        refused(self, "bad_stamp", verify, json.dumps(doc), 2046)
        doc = json.loads(text)
        doc["links"][1]["hash"] = "sha256"                            # a renewal over a hash of 256 bits
        refused(self, "hash", verify, json.dumps(doc), 2046)
        other = build([("sha256", 2026, ("ML-DSA-65",)), ("sha512", 2034, ("ML-DSA-65",))])
        doc, o = json.loads(text), json.loads(other)
        doc["links"][0] = o["links"][0]                               # a first stamp that holds, not the one covered
        refused(self, "bad_stamp", verify, json.dumps(doc), 2046)

    def test_the_second_imprint_covers_the_data_and_the_first_token(self):
        of = L.digest_of_bytes(DATA)
        first = L.append_link(None, "sha256", "rfc3161", b"token-one")
        want = hashlib.sha512(b"omega-renewal/1\x00" + hashlib.sha512(DATA).digest()
                              + hashlib.sha512((9).to_bytes(8, "big") + b"token-one").digest()).digest()
        self.assertEqual(L.next_imprint(first, of, "sha512"), want)
        self.assertEqual(L.next_imprint(None, of, "sha3_256"), hashlib.sha3_256(DATA).digest())
        two = L.append_link(first, "sha512", "rfc3161", b"t2")
        third = L.next_imprint(two, of, "sha3_384")
        before = (9).to_bytes(8, "big") + b"token-one" + (2).to_bytes(8, "big") + b"t2"
        self.assertEqual(third, hashlib.sha3_384(b"omega-renewal/1\x00" + hashlib.sha3_384(DATA).digest()
                                                 + hashlib.sha3_384(before).digest()).digest())
        self.assertNotEqual(L.next_imprint(L.append_link(None, "sha256", "rfc3161", b"token-onet2"), of, "sha3_384"),
                            third)                                    # the lengths keep two tokens apart from one

    def test_a_renewal_uses_a_hash_of_384_bits_or_more(self):
        of = L.digest_of_bytes(DATA)
        first = L.append_link(None, "sha256", "rfc3161", b"t")        # the first link is the stamp a work has
        for name in ("sha256", "sha3_256"):
            refused(self, "hash", L.next_imprint, first, of, name)
            refused(self, "hash", L.append_link, first, name, "rfc3161", b"t2")
        for name in ("sha384", "sha512", "sha3_384", "sha3_512"):
            self.assertEqual(len(L.next_imprint(first, of, name)), R.DEFAULT.hash_function(name)[1])
            L.append_link(first, name, "rfc3161", b"t2")
        self.assertEqual([n for n in sorted(R.DEFAULT.hashes()) if R.DEFAULT.long_term_hash(n)],
                         ["sha384", "sha3_384", "sha3_512", "sha512"])

    def test_what_the_stamp_check_may_answer(self):
        text = build([("sha256", 2026, ("RS256",))])
        for answer, reason in ((None, "bad_stamp"), ((at(2026),), "bad_stamp"), ([at(2026), ("RS256",)], "bad_stamp"),
                               ((at(2026), ["RS256"]), "bad_stamp"), ((at(2026), ()), "bad_stamp"),
                               ((at(2026), "RS256"), "bad_stamp"), (True, "bad_stamp"),
                               ((float(at(2026)), ("RS256",)), "time"), ((-1, ("RS256",)), "time"),
                               ((True, ("RS256",)), "time"), ((str(at(2026)), ("RS256",)), "time"),
                               ((at(2026), ("RS1",)), "algorithm"), ((at(2026), ("RS256", "HS256")), "algorithm"),
                               ((at(2026), (None,)), "algorithm"), ((at(2026), ("rs256",)), "algorithm")):
            refused(self, reason, verify, text, 2030, check=lambda *a, answer=answer: answer)
        for now in (-1, None, 1.5, "2030", True, L.MAX_TIME + 1):
            refused(self, "time", L.verify_renewal, text, L.digest_of_bytes(DATA), check_stamp, now)

    def test_the_digest_given_must_be_of_the_hash(self):
        text = build([("sha256", 2026, ("RS256",))])
        for d in (b"", b"x" * 31, b"x" * 33, "x" * 32, None, bytearray(32)):
            refused(self, "digest", L.verify_renewal, text, lambda name, d=d: d, check_stamp, at(2030))
        refused(self, "wrong_type", L.digest_of_bytes, "text")

    def test_a_document_of_an_extended_registry(self):
        e = R.DEFAULT.extended("work-registry/2", signatures={"FN-DSA-512": ("post-quantum", None, None)},
                               time_sources={"ots": "not_after"}, hashes={"blake2b": ("blake2b", 64)})
        old = build([("sha256", 2026, ("RS256",))])
        new = L.append_link(old, "blake2b", "ots", stamp(L.next_imprint(old, L.digest_of_bytes(DATA, e), "blake2b", e),
                                                        at(2034), ("FN-DSA-512",), "ots", "blake2b"), e)
        self.assertEqual(json.loads(new)["registry"], "work-registry/2")
        self.assertEqual(verify(new, 2046, registry=e)["links"], 2)
        self.assertEqual(verify(old, 2030, registry=e)["links"], 1)       # the old document is read by the new one
        refused(self, "registry", verify, new, 2046)                     # and the old registry does not guess
        doc = json.loads(new)
        doc["registry"] = "omega-registry/1"
        refused(self, "hash", verify, json.dumps(doc), 2046)

    def test_at_most_64_links(self):
        text = None
        for n in range(64):
            text = L.append_link(text, "sha512", "rfc3161", b"t%d" % n)
        refused(self, "too_many_links", L.append_link, text, "sha512", "rfc3161", b"more")
        refused(self, "too_many_links", L.next_imprint, text, L.digest_of_bytes(DATA), "sha512")
        doc = json.loads(text)
        with self.assertRaises(L.RenewalRefused) as c:           # 64 links are read: the refusal is of the first
            verify(text, 2046)                                    # token, which no authority of this test made
        self.assertEqual(c.exception.reason, "bad_stamp")
        doc["links"].append(doc["links"][0])
        refused(self, "too_many_links", verify, json.dumps(doc), 2046)

    def test_edges_of_a_token_and_of_the_time(self):
        one = L.append_link(None, "sha256", "rfc3161", b"t")       # a token of one byte is a token
        self.assertEqual(json.loads(one)["links"][0]["token"], "dA==")
        big = L.append_link(None, "sha256", "rfc3161", b"x" * L.MAX_TOKEN)
        for text in (one, big):
            got = L.verify_renewal(text, L.digest_of_bytes(DATA), lambda *a: (at(2026), ("ML-DSA-65",)), at(2026))
            self.assertEqual((got["not_after"], got["links"]), (at(2026), 1))       # a stamp made at `now` is read
        refused(self, "future", L.verify_renewal, one, L.digest_of_bytes(DATA),
                lambda *a: (at(2026) + 1, ("ML-DSA-65",)), at(2026))

    def test_append_refuses_what_verify_would(self):
        for name in ("sha1", "md5", "sha224", "SHA256", None):
            refused(self, "hash", L.append_link, None, name, "rfc3161", b"t")
            refused(self, "hash", L.next_imprint, None, L.digest_of_bytes(DATA), name)
        for kind in ("twine/1.0", "drand", "nist-beacon/2.0", "tsa", None):      # a lower bound is not a time-stamp
            refused(self, "kind", L.append_link, None, "sha256", kind, b"t")
        for token in (b"", b"x" * (L.MAX_TOKEN + 1), "text", None, bytearray(b"t")):
            refused(self, "token", L.append_link, None, "sha256", "rfc3161", token)
        self.assertEqual(len(json.loads(L.append_link(None, "sha256", "rfc3161", b"x" * L.MAX_TOKEN))["links"]), 1)


class Closed(unittest.TestCase):
    """every level of the document: an unknown name, a missing one, another type, a duplicate, another text"""

    def setUp(self):
        self.text = build([("sha256", 2026, ("RS256",)), ("sha512", 2034, ("ML-DSA-65",))])
        self.doc = json.loads(self.text)
        self.assertEqual(verify(self.text, 2046)["links"], 2)

    def bad(self, reason, change):
        doc = copy.deepcopy(self.doc)
        change(doc)
        refused(self, reason, verify, json.dumps(doc), 2046)

    def test_the_text_written_is_canonical(self):
        self.assertEqual(self.text, json.dumps(self.doc, sort_keys=True, separators=(",", ":")))
        self.assertEqual(sorted(self.doc), ["format", "links", "registry"])

    def test_names(self):
        self.bad("unknown_key", lambda d: d.update(note="x"))
        self.bad("unknown_key", lambda d: d["links"][0].update(time=1))
        self.bad("unknown_key", lambda d: d["links"][1].update({"": 0}))
        for k in ("format", "links", "registry"):
            self.bad("missing_key", lambda d, k=k: d.pop(k))
        for k in ("hash", "kind", "token"):
            self.bad("missing_key", lambda d, k=k: d["links"][1].pop(k))

    def test_values(self):
        for v in ("omega-renewal/2", "omega-renewal/1 ", "", None, 1, ["omega-renewal/1"]):
            self.bad("format", lambda d, v=v: d.update(format=v))
        for v in ("omega-registry/2", "", None, 1):
            self.bad("registry", lambda d, v=v: d.update(registry=v))
        for v in ([], {}, None, "x", 1):
            self.bad("shape", lambda d, v=v: d.update(links=v))
        for v in (None, "x", 1, []):
            self.bad("wrong_type", lambda d, v=v: d["links"].__setitem__(0, v))
        for v in ("sha1", "md5", "SHA-1", "sha224", "SHA256", "", None, 1):
            self.bad("hash", lambda d, v=v: d["links"][0].update(hash=v))
        for v in ("twine/1.0", "drand", "RFC3161", "", None, 1):
            self.bad("kind", lambda d, v=v: d["links"][0].update(kind=v))
        for v in (None, 1, ["x"]):
            self.bad("wrong_type", lambda d, v=v: d["links"][0].update(token=v))
        t = self.doc["links"][0]["token"]
        for v in ("", t + "\n", " " + t, t.rstrip("=") if t.endswith("=") else t[:-1], t.replace("+", "-"), "é",
                  t + "====", "!!!!", base64.b64encode(b"x" * (L.MAX_TOKEN + 1)).decode()):
            if v != t:
                self.bad("token", lambda d, v=v: d["links"][0].update(token=v))

    def test_base64_with_other_last_bits_is_another_text(self):
        raw = b"ab"                                   # "YWI=" and "YWJ=" decode alike in a lenient reader
        self.assertEqual(base64.b64decode("YWJ="), raw)
        self.bad("token", lambda d: d["links"][0].update({"token": "YWJ="}))

    def test_text_that_is_not_strict_json(self):
        for text in ("", "[]", "null", "{", self.text + "x", self.text.replace('"format"', '"format":"x","format"', 1),
                     self.text.replace("{", '{"links":[],', 1), "﻿" + self.text):
            with self.assertRaises(L.RenewalRefused) as c:
                verify(text, 2046)
            self.assertIn(c.exception.reason, ("json", "wrong_type"), text[:30])
        for text in (None, 1, self.text.encode(), [self.text]):
            refused(self, "wrong_type", verify, text, 2046)

    def test_a_refusal_never_repeats_a_value(self):
        doc = copy.deepcopy(self.doc)
        doc["links"][0]["hash"] = "CANARYHASH"
        doc["CANARYKEY"] = "CANARYVALUE"
        for d in (doc, {**self.doc, "format": "CANARYFORMAT"}, {**self.doc, "registry": "CANARYREG"}):
            with self.assertRaises(L.RenewalRefused) as c:
                verify(json.dumps(d), 2046)
            self.assertNotIn("CANARY", "%s %r" % (c.exception, c.exception))

    def test_generated_changes_of_the_text(self):
        """Any change of the text gives a refusal with a reason, or the same answer for the same JSON value."""
        rng = random.Random(4998)
        good = verify(self.text, 2046)
        accepted = 0
        for _ in range(1500):
            t = self.text
            i = rng.randrange(len(t))
            how = rng.randrange(5)
            if how == 0:
                t = t[:i] + t[i + 1:]
            elif how == 1:
                t = t[:i] + rng.choice('"{}[],:x0 \\\n') + t[i:]
            elif how == 2:
                t = t[:i] + chr((ord(t[i]) ^ (1 << rng.randrange(7))) or 65) + t[i + 1:]
            elif how == 3:
                t = t[:i]
            else:
                j = rng.randrange(len(t))
                t = t[:min(i, j)] + t[max(i, j):]
            try:
                got = verify(t, 2046)
            except L.RenewalRefused as e:
                self.assertIn(e.reason, L.REASONS)
                continue
            accepted += 1
            self.assertEqual(json.loads(t), self.doc, t)
            self.assertEqual(got, good)
        self.assertLess(accepted, 60)

    def test_generated_histories(self):
        """Random histories of stamps: the answer is the one of the rule written again here, case by case."""
        rng = random.Random(2046)
        names = sorted(R.DEFAULT.signatures())
        counts = {}
        for _ in range(1200):
            years, y = [], rng.randrange(2024, 2032)
            for _ in range(rng.randrange(1, 5)):
                years.append(y)
                y += rng.randrange(0, 9)
            now = years[-1] + rng.randrange(-1, 12)
            long_term = [n for n in sorted(R.DEFAULT.hashes()) if R.DEFAULT.long_term_hash(n)]
            steps = [(rng.choice(sorted(R.DEFAULT.hashes()) if k == 0 else long_term), yr,
                      tuple(rng.choice(names) for _ in range(rng.randrange(1, 4)))) for k, yr in enumerate(years)]
            want = None
            if now < years[-1]:
                want = "future"
            else:
                for n, (_, _, algs) in enumerate(steps):
                    limit = now if n == len(steps) - 1 else years[n + 1]
                    if any(a in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
                                 "Ed25519", "Ed448") and limit > 2035 for a in algs):
                        want = "expired" if n == len(steps) - 1 else "renewed_too_late"
                        break
            text = build(steps)
            try:
                got = verify(text, now)
                reason = None
                self.assertEqual((got["not_after"], got["links"]), (at(years[0]), len(steps)))
            except L.RenewalRefused as e:
                reason = e.reason
            self.assertEqual(reason, want, (steps, now))
            counts[reason] = counts.get(reason, 0) + 1
        for reason in (None, "future", "expired", "renewed_too_late"):       # the generator reaches every answer
            self.assertGreater(counts.get(reason, 0), 20, counts)


def _openssl3():
    try:
        v = O.run_openssl(["version"], env=dict(os.environ), timeout=60).stdout.split()
    except O.NotRun:
        return False
    return v[0] == b"OpenSSL" and int(v[1].split(b".")[0]) >= 3


@unittest.skipUnless(_openssl3(), "openssl 3 or later is not on PATH: no RFC 3161 token can be made here")
class Years(unittest.TestCase):
    """The year of a time is found by arithmetic: time.gmtime of Windows raises OSError after the year 3000."""

    def test_the_year_of_every_kind_of_day(self):
        import time
        days = [0, 59, 60, 365, 789, 11016, 11017, 47541, 47542, 383400, L.MAX_TIME // 86400]
        days += [calendar.timegm((y, m, d, 0, 0, 0)) // 86400 for y in (1972, 2000, 2035, 2036, 2100, 2400, 3000,
                                                                        3001, 9999) for m, d in ((1, 1), (2, 28),
                                                                                                 (2, 28), (3, 1),
                                                                                                 (12, 31))]
        rnd = random.Random(8)
        days += [rnd.randrange(0, L.MAX_TIME // 86400 + 1) for _ in range(5000)]
        for day in days:
            for s in (day * 86400, min(day * 86400 + 86399, L.MAX_TIME)):
                self.assertEqual(L._year(s), time.gmtime(s).tm_year, s)

    def test_after_the_year_3000_as_on_windows(self):
        import time
        real = time.gmtime

        def windows_gmtime(s=None):
            if s is not None and s > 32536799999:
                raise OSError(22, "Invalid argument")
            return real(s)
        text = build([("sha256", 2030, ("ML-DSA-65",))])
        time.gmtime = windows_gmtime
        try:
            out = L.verify_renewal(text, L.digest_of_bytes(DATA), check_stamp, L.MAX_TIME)
            refused(self, "expired", verify, build([("sha256", 2030, ("RS256",))]), 3001)
        finally:
            time.gmtime = real
        self.assertEqual((out["links"], out["renew_by"]), (1, None))


class RealTokens(unittest.TestCase):
    """Two RFC 3161 tokens of an authority made here, the second over the imprint that covers the first."""
    EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
           "[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n"
           "[ req ]\ndistinguished_name = dn\n[ dn ]\n")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(self.p("ext.cnf"), "w") as f:
            f.write(self.EXT)
        self.do("genrsa", "-out", self.p("root.key"), "2048")
        self.do("req", "-new", "-x509", "-config", self.p("ext.cnf"), "-extensions", "ca", "-key", self.p("root.key"),
                "-subj", "/CN=r", "-days", "2", "-out", self.p("root.crt"))
        self.do("genrsa", "-out", self.p("tsa.key"), "2048")
        self.do("req", "-new", "-config", self.p("ext.cnf"), "-key", self.p("tsa.key"), "-subj", "/CN=t", "-out",
                self.p("tsa.csr"))
        self.do("x509", "-req", "-in", self.p("tsa.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("root.key"),
                "-set_serial", "9", "-sha256", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "tsa",
                "-out", self.p("tsa.crt"))
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key")}
        with open(self.p("serial"), "w") as f:
            f.write("01\n")
        with open(self.p("tsa.cnf"), "w") as f:
            f.write("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                    "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256, sha512\n"
                    "ess_cert_id_alg = sha256\n" % (c["serial"], c["tsa.crt"], c["tsa.key"]))

    def p(self, name):
        return os.path.join(self.d, name)

    def do(self, *args):
        r = O.run_openssl(list(args), env=dict(os.environ), timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def token(self, imprint, md):
        self.do("ts", "-query", "-digest", imprint.hex(), "-" + md, "-cert", "-out", self.p("q.tsq"))
        self.do("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1",
                "-out", self.p("r.tsr"))
        with open(self.p("r.tsr"), "rb") as f:
            return f.read()

    def check(self, kind, token, hash_name, imprint):
        with open(self.p("in.tsr"), "wb") as f:
            f.write(token)
        if O.weak_token_signature(token) is not None:
            return None
        got = O.run_openssl(["ts", "-verify", *O.CHAIN, "-digest", imprint.hex(), "-in", self.p("in.tsr"),
                             "-CAfile", self.p("root.crt")], env=dict(os.environ), timeout=120)
        if got.returncode != 0:
            return None
        text = self.do("ts", "-reply", "-in", self.p("in.tsr"), "-text").stdout.decode("utf-8", "replace")
        m = re.search(r"Time stamp: (\w{3}) +(\d+) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4}) GMT", text)
        month = "JanFebMarAprMayJunJulAugSepOctNovDec".index(m.group(1)) // 3 + 1
        when = calendar.timegm((int(m.group(6)), month, int(m.group(2)), int(m.group(3)), int(m.group(4)),
                                int(m.group(5))))
        return when, ("RS256", "RS256")                      # the token's signature and the authority's certificate

    def test_two_real_tokens(self):
        of = L.digest_of_bytes(DATA)
        one = L.append_link(None, "sha256", "rfc3161", self.token(L.next_imprint(None, of, "sha256"), "sha256"))
        two = L.append_link(one, "sha512", "rfc3161", self.token(L.next_imprint(one, of, "sha512"), "sha512"))
        first = L.verify_renewal(one, of, self.check, at(2035))
        got = L.verify_renewal(two, of, self.check, at(2035))
        self.assertEqual((got["links"], got["not_after"], got["renew_by"]), (2, first["not_after"], 2035))
        self.assertLessEqual(got["not_after"], got["last_stamp"])
        refused(self, "expired", L.verify_renewal, two, of, self.check, at(2036))
        refused(self, "bad_stamp", L.verify_renewal, two, L.digest_of_bytes(DATA + b"!"), self.check, at(2035))
        doc = json.loads(two)
        doc["links"][1]["token"] = doc["links"][0]["token"]       # a real token, not over the second imprint
        refused(self, "bad_stamp", L.verify_renewal, json.dumps(doc), of, self.check, at(2035))


if __name__ == "__main__":
    unittest.main()
