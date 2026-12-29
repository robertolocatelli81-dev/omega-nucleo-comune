# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "A check by openssl", rule 7: genTime and accuracy of a RFC 3161 token, against an oracle written here that
works on fractions and builds the DER itself."""
import datetime
import itertools
import os
import random
import re
import sys
import tempfile
import unittest
from fractions import Fraction

import _common  # noqa: F401
from nucleo import openssl as O
from test_openssl import _openssl3

EPOCH = datetime.datetime(1970, 1, 1)
SIGNED, TST = "2a864886f70d010702", "2a864886f70d0109100104"


def tlv(tag, v):
    n = len(v)
    if n < 0x80:
        return bytes([tag, n]) + v
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + v


def integer(v, tag=0x02):
    return tlv(tag, v.to_bytes(v.bit_length() // 8 + 1, "big", signed=True))


HEAD = [integer(1), tlv(0x06, b"\x2a\x03"), tlv(0x30, tlv(0x30, tlv(0x06, b"\x2a")) + tlv(0x04, b"x" * 32)), integer(7)]
ORDERING, NONCE, TSA, EXTENSIONS = tlv(0x01, b"\xff"), integer(99), tlv(0xA0, tlv(0xA4, b"")), tlv(0xA1, b"")


def reply(info, kind=SIGNED, ctype=TST, octet=0x04, status=b"\x00", token=True, more=b""):
    content = tlv(0x30, tlv(0x06, bytes.fromhex(ctype)) + tlv(0xA0, tlv(octet, info) + more))
    sd = tlv(0x30, integer(3) + tlv(0x31, b"") + content + tlv(0x31, b""))
    return tlv(0x30, tlv(0x30, tlv(0x02, status)) + (tlv(0x30, tlv(0x06, bytes.fromhex(kind)) + tlv(0xA0, sd))
                                                    if token else b""))


def tst(when=b"20261226120000Z", *rest, head=HEAD, tag=0x18):
    return reply(tlv(0x30, b"".join(head) + tlv(tag, when) + b"".join(rest)))


class TokenTime(unittest.TestCase):
    def refused(self, der, reason, msg=None):
        with self.assertRaises(O.TokenTimeRefused, msg=msg) as cm:
            O.token_time(der)
        self.assertEqual(cm.exception.reason, reason, msg)
        self.assertIn(reason, O.TIME_REASONS)

    def test_examples_of_the_rfc(self):
        for text, whole, micros in (("19920521000000Z", (1992, 5, 21), 0), ("19920622123421Z", (1992, 6, 22, 12, 34, 21), 0),
                                    ("19920722132100.3Z", (1992, 7, 22, 13, 21), 300000),
                                    ("19990609001326.34352Z", (1999, 6, 9, 0, 13, 26), 343520)):
            want = (datetime.datetime(*whole) - EPOCH) // datetime.timedelta(microseconds=1) + micros
            self.assertEqual(O.token_time(tst(text.encode())), (want, None, None, None), text)

    def test_not_stated_is_not_zero(self):
        g = (datetime.datetime(2026, 12, 26, 12) - EPOCH) // datetime.timedelta(microseconds=1)
        for rest in ((), (ORDERING,), (NONCE,), (ORDERING, NONCE, TSA, EXTENSIONS)):
            self.assertEqual(O.token_time(tst(b"20261226120000Z", *rest)), O.TokenTime(g, None, None, None))
            zero = O.token_time(tst(b"20261226120000Z", tlv(0x30, b""), *rest))   # a missing part of a stated one is zero
            self.assertEqual(zero, O.TokenTime(g, 0, g, g))
            self.assertEqual(O.token_time(tst(b"20261226120000Z", tlv(0x30, integer(0)), *rest)), zero)
        for x in zero:
            self.assertIs(type(x), int)

    def test_accuracy_generated(self):
        """every subset of the three parts with values at and around each bound: the oracle says which are in the format"""
        seconds = (None, -1, 0, 1, 127, 128, 255, 256, 86400, 86401, 2 ** 31 - 1, 2 ** 31, 2 ** 32, 2 ** 64)
        parts = (None, -1, 0, 1, 127, 128, 500, 999, 1000, 65536)
        g = (datetime.datetime(2026, 12, 26, 12) - EPOCH) // datetime.timedelta(microseconds=1)
        good = 0
        for s, ms, us in itertools.product(seconds, parts, parts):
            acc = b"".join(integer(v, t) for v, t in ((s, 0x02), (ms, 0x80), (us, 0x81)) if v is not None)
            der = tst(b"20261226120000Z", tlv(0x30, acc), ORDERING)
            if (s is None or 0 <= s < 2 ** 31) and all(v is None or 1 <= v <= 999 for v in (ms, us)):
                a = (s or 0) * 10 ** 6 + (ms or 0) * 1000 + (us or 0)
                self.assertEqual(O.token_time(der), (g, a, g - a, g + a), (s, ms, us))
                good += 1
            else:
                self.refused(der, "accuracy", (s, ms, us))
        self.assertEqual(good, 10 * 6 * 6)   # the control: both sides were met

    def test_accuracy_in_another_form(self):
        one, ms, us = integer(1), integer(5, 0x80), integer(5, 0x81)
        for acc in (
                    ms + one, us + ms, us + one, one + one, ms + ms, us + us, one + ms + ms, one + us + ms,
                    one + ms + us + us,
                    b"\x02\x00", b"\x80\x00", b"\x02\x02\x00\x01", b"\x80\x02\x00\x05", b"\x02\x02\x00\x7f",
                    b"\x02\x05\x00\x7f\xff\xff\xff", b"\x02\x81\x01\x01", b"\x02\x80\x01\x00\x00", b"\x02", b"\x02\x02\x01",
                    tlv(0x82, b"\x01"), tlv(0xA0, one), tlv(0xA1, one), tlv(0x30, one), tlv(0x0A, b"\x01"), one + b"\x00",
                    b"\x05\x00", b"\x00"):
            self.refused(tst(b"20261226120000Z", tlv(0x30, acc)), "accuracy", acc.hex())
        self.assertEqual(O.token_time(tst(b"20261226120000Z", tlv(0x30, one + ms + us)))[1], 1005005)   # the control
        for n in (0x7F, 0x80, 999):                      # 128 is written 00 80: that zero octet belongs to it
            self.assertEqual(O.token_time(tst(b"20261226120000Z", tlv(0x30, integer(n, 0x80))))[1], n * 1000)

    def test_accuracy_every_short_content(self):
        """every content of one octet, and 1792 of two, for each tag: the value, or a refusal if not in the shortest form"""
        for tag, unit in ((0x02, 10 ** 6), (0x80, 1000), (0x81, 1)):
            for v in [bytes([a]) for a in range(256)] + [bytes(x) for x in itertools.product(
                    range(256), (0, 1, 127, 128, 231, 232, 255))]:
                n = int.from_bytes(v, "big", signed=True)
                shortest = len(v) == 1 or integer(n)[2:] == v
                der = tst(b"20261226120000Z", tlv(0x30, tlv(tag, v)))
                if shortest and (n >= 0 if tag == 0x02 else 1 <= n <= 999):
                    self.assertEqual(O.token_time(der)[1], n * unit, (tag, v))
                else:
                    self.refused(der, "accuracy", (tag, v))

    def test_fractions_generated(self):
        """the interval holds the exact one, and is at most one microsecond longer: fractions of 1 to 40 digits"""
        rng = random.Random(20261226)
        for i in range(3000):
            t = datetime.datetime(rng.randrange(1, 10000), rng.randrange(1, 13), rng.randrange(1, 29), rng.randrange(24),
                                  rng.randrange(60), rng.randrange(60))
            digits = "".join(rng.choice("0123456789") for _ in range(rng.choice((0, 1, 5, 6, 7, 39))))
            digits += rng.choice("123456789")
            text = "%04d%s.%sZ" % (t.year, t.strftime("%m%d%H%M%S"), digits)
            exact = (t - EPOCH) // datetime.timedelta(microseconds=1) + Fraction(int(digits), 10 ** len(digits)) * 10 ** 6
            s, ms, us = rng.choice((None, 0, 1, 61, 2 ** 31 - 1)), rng.choice((None, 1, 999)), rng.choice((None, 1, 999))
            acc = b"".join(integer(v, tag) for v, tag in ((s, 0x02), (ms, 0x80), (us, 0x81)) if v is not None)
            a = (s or 0) * 10 ** 6 + (ms or 0) * 1000 + (us or 0)
            got = O.token_time(tst(text.encode(), tlv(0x30, acc)))
            self.assertEqual(got, (exact // 1, a, (exact - a) // 1, -(-(exact + a) // 1)), (i, text))
            self.assertEqual(O.token_time(tst(text.encode())), (exact // 1, None, None, None), text)
        many = O.token_time(tst(b"20261226120000." + b"0" * 100000 + b"1Z", tlv(0x30, b"")))   # int() stops at 4300 digits
        self.assertEqual((many.earliest, many.latest - many.earliest), (many.gen_time, 1))

    def test_gen_time_in_another_form(self):
        good = b"20240229235959.5Z"
        self.assertEqual(O.token_time(tst(good))[0] % 10 ** 6, 500000)
        for bad in (
                    b"", b"Z", b"20261226120000", b"202612261200Z", b"2026122612Z", b"20261226120000.Z",
                    b"20261226120000.0Z",
                    b"20261226120000.50Z", b"20261226120000,5Z", b"20261226120000+0000", b"20261226120000.5+0100",
                    b"261226120000Z", b"20261226120000z", b"20261226120000Z\n", b"20261226120000Z\x00", b" 20261226120000Z",
                    b"20230229120000Z", b"20261326120000Z", b"20260026120000Z", b"20261200120000Z", b"20261226240000Z",
                    b"20261226126000Z", b"20261231235960Z", b"00000101000000Z", b"-0261226120000Z", b"+2026122612000Z",
                    chr(0xFF12).encode() + b"0261226120000Z",   # a digit of another script
                    b"20261226120000.5.5Z", b"2026122612000 Z", b"20261226_20000Z"):
            self.refused(tst(bad), "gen_time", bad)
        for i in range(len(good)):                       # every octet of a good one changed to every other value
            for b in range(256):
                text = good[:i] + bytes([b]) + good[i + 1:]
                try:
                    real = re.fullmatch(rb"[0-9]{14}\.[1-9]Z", text) and text[12:14] < b"60"   # strptime takes 60 and 61
                    t = datetime.datetime.strptime(text[:14].decode("latin-1"), "%Y%m%d%H%M%S")
                except ValueError:
                    real = None
                if real:
                    self.assertEqual(O.token_time(tst(text))[0], (t - EPOCH) // datetime.timedelta(microseconds=1)
                                     + int(text[15:16]) * 100000, text)
                else:
                    self.refused(tst(text), "gen_time", text)

    def test_the_fields_in_their_order(self):
        """every sequence of up to four of the five optional fields, and all five: read only in the order of the RFC"""
        acc = tlv(0x30, integer(1))
        opt = {"acc": acc, "ordering": ORDERING, "nonce": NONCE, "tsa": TSA, "extensions": EXTENSIONS}
        names, read = list(opt), 0
        for n in range(6):
            for some in itertools.product(names, repeat=n) if n < 5 else [names]:
                der = tst(b"20261226120000Z", *(opt[x] for x in some))
                at = [names.index(x) for x in some]
                if at == sorted(set(at)):
                    self.assertEqual(O.token_time(der)[1], 10 ** 6 if "acc" in some else None, some)
                    read += 1
                else:
                    self.refused(der, "not_read", some)
        self.assertEqual(read, 32)
        for i in range(4):                               # the five fields before them, one missing, twice, or another
            self.refused(tst(head=HEAD[:i] + HEAD[i + 1:]), "not_read", i)
            self.refused(tst(head=HEAD[:i + 1] + HEAD[i:]), "not_read", i)
            self.refused(tst(head=HEAD[:i] + [tlv(0x0C, b"x")] + HEAD[i + 1:]), "not_read", i)
        for version in (0, 2, -1, 256):
            self.refused(tst(head=[integer(version)] + HEAD[1:]), "not_read", version)
        self.refused(tst(tag=0x17), "not_read")          # UTCTime
        for rest in ([], [acc], [acc, ORDERING]):        # no genTime
            self.refused(reply(tlv(0x30, b"".join(HEAD + rest))), "not_read", rest)
        self.refused(tst(b"20261226120000Z", tlv(0x0C, b"x")), "not_read")
        self.refused(tst(b"20261226120000Z", acc, tlv(0xA2, b"")), "not_read")

    def test_the_message_imprint(self):
        oid, digest, null = tlv(0x06, b"\x2a"), tlv(0x04, b"x" * 32), b"\x05\x00"

        def of(*parts):
            return tst(head=HEAD[:2] + [tlv(0x30, b"".join(parts))] + HEAD[3:])
        for good in (of(tlv(0x30, oid), digest), of(tlv(0x30, oid + null), digest)):
            self.assertEqual(O.token_imprint(good), ("1.2", b"x" * 32))
        for bad in (of(tlv(0x30, digest), digest), of(tlv(0x30, oid), oid), of(tlv(0x30, oid + null * 2), digest),
                    of(tlv(0x30, oid + b"\x05\x01x"), digest), of(tlv(0x31, oid), digest), of(tlv(0x30, b""), digest),
                    of(tlv(0x30, oid)), of(tlv(0x30, oid), digest, digest), b""):
            with self.assertRaises(O.TokenTimeRefused) as cm:
                O.token_imprint(bad)
            self.assertEqual(cm.exception.reason, "not_read")
        with self.assertRaises(O.TokenTimeRefused) as cm:
            O.token_imprint(reply(b"", token=False))
        self.assertEqual(cm.exception.reason, "no_token")

    def test_the_token_around_it(self):
        info = O._der_items(b"".join(HEAD) + tlv(0x18, b"20261226120000Z"))
        info = tlv(0x30, b"".join(tlv(t, v) for t, v in info))
        good = reply(info)
        self.assertEqual(O.token_time(good)[1:], (None, None, None))
        for same in (bytearray(good), memoryview(good)):
            self.assertEqual(O.token_time(same), O.token_time(good))
        for bad in (b"", good + b"\x00", good[:-1], good + good, tlv(0x31, good[2:]), tlv(0x30, b""), reply(info, kind="2a"),
                    reply(info, ctype="2a"), reply(info, octet=0x24), reply(info, more=tlv(0x04, info)), reply(info + info),
                    reply(b""), reply(tlv(0x30, b"")), reply(info + b"\x00"), reply(tlv(0x31, info[2:])),
                    b"\x30\x80" + good[2:] + b"\x00\x00",
                    tlv(0x30, tlv(0x30, b"") * 3), tlv(0x30, tlv(0x30, integer(0)) + tlv(0x31, b""))):
            self.refused(bad, "not_read", bad[:20].hex())
        def tagged(t):                                   # every tag from the reply to the TSTInfo, given one by one
            econtent = tlv(t[5], tlv(t[6], bytes.fromhex(TST)) + tlv(t[7], tlv(t[8], info)))
            token = tlv(t[2], bytes.fromhex(SIGNED)) + tlv(t[3], tlv(t[4], integer(3) + tlv(0x31, b"") + econtent))
            return tlv(t[0], tlv(0x30, integer(0)) + tlv(t[1], token))
        tags = [0x30, 0x30, 0x06, 0xA0, 0x30, 0x30, 0x06, 0xA0, 0x04]
        self.assertEqual(O.token_time(tagged(tags)), O.token_time(good))
        for i, other in itertools.product(range(9), (0x02, 0x04, 0x06, 0x24, 0x30, 0x31, 0x80, 0xA0, 0xA1)):
            if other != tags[i]:
                self.refused(tagged(tags[:i] + [other] + tags[i + 1:]), "not_read", (i, other))
        for status in (b"\x00", b"\x02"):
            self.refused(reply(info, token=False, status=status), "no_token")
        token = tlv(*O._der_items(O._der_items(good)[0][1])[1])
        for status in (integer(0), tlv(0x31, integer(0)), tlv(0x30, b""), tlv(0x30, tlv(0x0C, b"x")), tlv(0x04, b""),
                       tlv(0x30, integer(0) + b"\x00")):   # not a PKIStatusInfo: with a token and without
            self.refused(tlv(0x30, status + token), "not_read", status.hex())
            self.refused(tlv(0x30, status), "not_read", status.hex())
        rejected = tlv(0x30, integer(2) + tlv(0x30, tlv(0x0C, b"x")) + tlv(0x03, b"\x00"))   # the value: openssl judges it
        self.assertEqual(O.token_time(tlv(0x30, rejected + token)), O.token_time(good))
        self.refused(tlv(0x30, rejected), "no_token")
        for cut in range(len(good)):                     # cut or an octet changed anywhere: an answer or a refusal
            self.refused(good[:cut], "not_read", cut)
            for x in (0x00, 0x01, 0x30, 0x7F, 0x80, 0xFF):
                try:
                    O.token_time(good[:cut] + bytes([x]) + good[cut + 1:])
                except O.TokenTimeRefused as e:
                    self.assertIn(e.reason, O.TIME_REASONS)
        for other in (None, 5, True, "text", [1, 2], 1.5):
            with self.assertRaises(TypeError, msg=repr(other)):
                O.token_time(other)
        self.assertTrue(issubclass(O.TokenTimeRefused, ValueError))
        self.assertEqual(O.TIME_REASONS, ("no_token", "not_read", "gen_time", "accuracy"))

    @unittest.skipUnless(_openssl3(), "OpenSSL 3 or later: LibreSSL and 1.1.1 are not the second reader here")
    def test_tokens_openssl_makes(self):
        """`openssl ts -reply` with each form of accuracy, read by openssl (`-text`) and here"""
        env = dict(os.environ)

        def run(*args):
            r = O.run_openssl(list(args), env=env, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.decode("latin-1")
        with tempfile.TemporaryDirectory() as d:
            def p(name):
                return os.path.join(d, name).replace(os.sep, "/")
            for accuracy, digits, want in (("", 0, None), ("accuracy = secs:1", 0, 10 ** 6),
                                           ("accuracy = secs:7, millisecs:500, microsecs:3", 3, 7500003),
                                           ("accuracy = millisecs:999, microsecs:999", 6, 999999),
                                           ("accuracy = microsecs:128", 6, 128)):
                with open(p("t.cnf"), "w", encoding="utf-8") as f:
                    f.write("[ req ]\ndistinguished_name = dn\n[ dn ]\n[ x ]\nextendedKeyUsage = critical,timeStamping\n"
                            "[ tsa ]\ndefault_tsa = t\n[ t ]\nserial = %s\nsigner_cert = %s\nsigner_key = %s\n"
                            "signer_digest = sha256\ndefault_policy = 1.2.3.4\ndigests = sha256\ness_cert_id_alg = sha256\n"
                            "clock_precision_digits = %d\n%s\n" % (p("serial"), p("c.pem"), p("k.pem"), digits, accuracy))
                if not os.path.exists(p("c.pem")):
                    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=t", "-days", "30", "-sha256",
                        "-config", p("t.cnf"), "-extensions", "x", "-keyout", p("k.pem"), "-out", p("c.pem"))
                run("ts", "-query", "-digest", "ab" * 32, "-sha256", "-out", p("q"), "-config", p("t.cnf"))
                run("ts", "-reply", "-queryfile", p("q"), "-config", p("t.cnf"), "-out", p("r"))
                with open(p("r"), "rb") as f:
                    got = O.token_time(f.read())
                text = run("ts", "-reply", "-in", p("r"), "-text", "-config", p("t.cnf"))
                self.assertEqual(got.accuracy, want, text)
                m = re.search(r"Time stamp: (\w+ +\d+ \d+:\d+:\d+)(\.\d+)? (\d+) GMT", text)
                t = datetime.datetime.strptime(m.group(1) + " " + m.group(3), "%b %d %H:%M:%S %Y")
                self.assertEqual(got.gen_time, (t - EPOCH) // datetime.timedelta(microseconds=1)
                                 + int(Fraction("0" + (m.group(2) or "")) * 10 ** 6), text)
                if want is None:
                    self.assertIn("Accuracy: unspecified", text)
                else:
                    self.assertEqual((got.earliest, got.latest), (got.gen_time - want, got.gen_time + want))


if __name__ == "__main__":
    sys.exit(unittest.main())
