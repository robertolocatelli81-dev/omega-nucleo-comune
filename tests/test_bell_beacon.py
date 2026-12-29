# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""bell_beacon: the rule "A Twine beacon" of README.md, tried on records signed here with a key made here.

Every refusal of a closed rule is tried on a record whose CID and signature were made again after the change, so that
the rule refuses it and not the hash. The records of the CU Randomness Beacon are not in this repository (no licence
on them was found on 2026-12-18): with NUCLEO_TWINE_VECTORS set to a folder of them, saved from the API, the class
RealRecords checks them; the sha256 of the files read on 2026-12-18 are in REAL_SHA256."""
import base64
import copy
import hashlib
import json
import os
import random
import unittest

import _common  # noqa: F401
from nucleo import bell_beacon as bb
from nucleo.bell_beacon import REASONS, BeaconRefused, parse_cid, verify_run, verify_strand, verify_tixel


def _probable_prime(rnd, bits):
    small = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
    while True:
        c = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if any(c % p == 0 for p in small):
            continue
        d, r = c - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(24):
            x = pow(rnd.randrange(2, c - 1), d, c)
            if x in (1, c - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, c)
                if x == c - 1:
                    break
            else:
                break
        else:
            return c


def make_key(seed, bits=2048):
    rnd = random.Random(seed)
    while True:
        p, q = _probable_prime(rnd, bits // 2), _probable_prime(rnd, bits // 2)
        n = p * q
        if p != q and n.bit_length() == bits and (p - 1) % 65537 and (q - 1) % 65537:
            return n, pow(65537, -1, (p - 1) * (q - 1))


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def int_b64u(x):
    return b64u(x.to_bytes((x.bit_length() + 7) // 8, "big"))


def sign(key, payload, header=b'{"alg":"RS256"}'):
    n, d = key
    k = (n.bit_length() + 7) // 8
    signing_input = b64u(header) + "." + b64u(payload)
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(signing_input.encode()).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return signing_input + "." + b64u(pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big"))


def cid_of(data, code=0x14):
    raw = bytes([1, 0x71]) + bb.multihash(code, bb.dag_cbor(data))
    return bb.Cid("b" + base64.b32encode(raw).decode().rstrip("=").lower(), raw, code, raw[4:])


def to_dag_json(v):
    if isinstance(v, bb.Cid):
        return {"/": v.text}
    if isinstance(v, bytes):
        return {"/": {"bytes": base64.b64encode(v).decode().rstrip("=")}}
    if isinstance(v, dict):
        return {k: to_dag_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [to_dag_json(x) for x in v]
    return v


def seal(content, key, header=b'{"alg":"RS256"}', code=0x14):
    """A record as the API serves it: content signed (payload = multihash of its DAG-CBOR), CID over content+signature."""
    data = {"content": content, "signature": sign(key, bb.multihash(code, bb.dag_cbor(content)), header)}
    return {"cid": cid_of(data, code), "data": data}


def text(record):
    return json.dumps(to_dag_json(record))


KEY = make_key(1)
OTHER = make_key(2)


def strand_content(rsa=KEY, **over):
    c = {"specification": "twine/1.0.x/diqrng/1.0.x", "key": {"alg": "RS256", "e": "AQAB", "kty": "RSA",
         "n": int_b64u(rsa[0])}, "links_radix": 32, "meta": {"name": "test"}, "mixins": [], "source": "example.org"}
    c.update(over)
    return c


def make_run(strand, count, key=KEY, start=0):
    out, prev = [], None
    for i in range(start, start + count):
        links = [] if i == 0 else [prev["cid"] if prev else cid_of({"x": i})]
        rec = seal({"chain": strand["cid"], "index": i, "links": links, "mixins": [], "source": "example.org",
                    "payload": {"timestamp": "2026-12-18T00:00:%02d.000Z" % (i % 60), "n": i, "b": b"\x01\x02"}}, key)
        out.append(rec)
        prev = rec
    return out


STRAND = seal(strand_content(), KEY)
RUN = make_run(STRAND, 4)


class Accepts(unittest.TestCase):
    def test_strand_run_and_not_before(self):
        s = verify_strand(text(STRAND), pinned=STRAND["cid"].text)
        tix = verify_run(s, [text(r) for r in RUN])
        self.assertEqual([t.index for t in tix], [0, 1, 2, 3])
        self.assertEqual(tix[2].declared_timestamp, "2026-12-18T00:00:02.000Z")
        nb = bb.not_before(text(STRAND), text(RUN[3]), STRAND["cid"].text)
        self.assertEqual(nb, {"chain": STRAND["cid"].text, "index": 3, "cid": RUN[3]["cid"].text,
                              "declared_timestamp": "2026-12-18T00:00:03.000Z", "signature_algorithm": "RS256",
                              "time_source": "twine/1.0"})
        from nucleo.registry import DEFAULT          # the names not_before gives are names of the registry
        self.assertEqual(DEFAULT.time_source_role(nb["time_source"]), "not_before")
        self.assertEqual(DEFAULT.allowed_until(nb["signature_algorithm"]), 2035)
        self.assertEqual({h for h, _ in bb.HASHES.values()} - set(DEFAULT.hashes()), set())
        self.assertLessEqual(set(bb.CURBY_STOPPED), set(bb.CURBY_CHAINS))
        self.assertEqual(bb.CURBY_STOPPED["CURBy-Q"], "2025-08-22")
        self.assertNotIn("CURBy-RNG", bb.CURBY_STOPPED)

    def test_not_before_needs_its_pin(self):
        # without the pin, any chain signed by any key passes: not_before promises the pinned chain
        _refuse(self, "not_pinned", lambda: bb.not_before(text(STRAND), text(RUN[3]), None))
        _refuse(self, "not_pinned", lambda: bb.not_before(text(STRAND), text(RUN[3]), cid_of({"other": 1}).text))
        _refuse(self, "bad_cid", lambda: bb.not_before(text(STRAND), text(RUN[3]), 5))

    def test_a_run_is_a_list(self):
        s = verify_strand(text(STRAND))
        for bad in (None, 5, text(RUN[0]), iter([text(RUN[0])])):
            _refuse(self, "wrong_type", lambda: verify_run(s, bad), repr(bad)[:20])
        self.assertEqual(len(verify_run(s, tuple(text(r) for r in RUN[:2]))), 2)

    def test_every_hash_of_the_list(self):
        for code in bb.HASHES:
            st = seal(strand_content(), KEY, code=code)
            self.assertEqual(verify_strand(text(st)).cid.code, code)

    def test_one_link_twice(self):
        # a skip list can name one CID twice (CURBy-Q pulse 84000, 2026-12-18)
        rec = seal({"chain": STRAND["cid"], "index": 5, "links": [RUN[0]["cid"], RUN[0]["cid"]], "mixins": [],
                    "source": "s", "payload": None}, KEY)
        self.assertEqual(verify_tixel(text(rec), verify_strand(text(STRAND))).index, 5)


class DagCbor(unittest.TestCase):
    """RFC 8949 Appendix A, and the DAG-CBOR order of map keys (length first)."""

    def test_vectors(self):
        cases = [(0, "00"), (23, "17"), (24, "1818"), (100, "1864"), (1000, "1903e8"), (1000000, "1a000f4240"),
                 (2 ** 64 - 1, "1bffffffffffffffff"), (-1, "20"), (-1000, "3903e7"), (-(2 ** 64), "3bffffffffffffffff"),
                 (1.1, "fb3ff199999999999a"), (1.0, "fb3ff0000000000000"), (-0.0, "fb8000000000000000"),
                 (False, "f4"), (True, "f5"), (None, "f6"), ("", "60"), ("a", "6161"), ("ü", "62c3bc"),
                 (b"\x01\x02\x03\x04", "4401020304"), ([1, [2, 3]], "8201820203"),
                 ({"b": 1, "aa": 2, "a": 3}, "a3616103616201626161" + "02")]
        for value, hexa in cases:
            self.assertEqual(bb.dag_cbor(value).hex(), hexa, value)

    def test_refused(self):
        for value, reason in ((2 ** 64, "integer_range"), (-(2 ** 64) - 1, "integer_range"), (float("nan"), "float"),
                              (float("inf"), "float"), (object(), "wrong_type"), ({1: 2}, "wrong_type")):
            with self.assertRaises(BeaconRefused) as cm:
                bb.dag_cbor(value)
            self.assertEqual(cm.exception.reason, reason)


class Cids(unittest.TestCase):
    def test_refused_forms(self):
        good = STRAND["cid"]
        raw = good.raw
        b32 = lambda r: "b" + base64.b32encode(r).decode().rstrip("=").lower()  # noqa: E731
        bad = {
            "upper case": good.text.upper(),
            "base58 (CIDv0 form)": "Qm" + good.text[2:],
            "another multibase": "B" + good.text[1:],
            "padding": good.text + "=",
            "bits left over": good.text + "a",
            "cut": good.text[:-3],
            "version 0": b32(b"\x00" + raw[1:]),   # classe-ok: C179 the version is always 1
            "codec raw": b32(bytes([1, 0x55]) + raw[2:]),
            "length short": b32(raw[:3] + bytes([63]) + raw[4:-1]),
            "trailing byte": b32(raw + b"\x00"),
            "varint not shortest": b32(bytes([0x81, 0x00]) + raw[1:]),
            "empty": "b",
            "not a string": 7,
        }
        for name, value in bad.items():
            with self.assertRaises(BeaconRefused, msg=name) as cm:
                parse_cid(value)
            self.assertEqual(cm.exception.reason, "bad_cid", name)
        for code in (0x11, 0xB220, 0x1E, 0x15, 0x17):      # sha1, blake2b-256, blake3, sha3-384, sha3-224
            raw2 = bytes([1, 0x71]) + _varint(code) + bytes([32]) + bytes(32)
            with self.assertRaises(BeaconRefused) as cm:
                parse_cid(b32(raw2))
            self.assertEqual(cm.exception.reason, "hash_not_allowed", hex(code))

    def test_reserved_slash(self):
        for v in ({"/": "x", "y": 1}, {"/": {"bytes": "AA", "x": 1}}, {"/": 3}, {"/": {"other": "AA"}}, {"/": None}):
            with self.assertRaises(BeaconRefused) as cm:
                bb.from_dag_json({"a": v})
            self.assertEqual(cm.exception.reason, "reserved_slash", v)

    def test_bytes_forms(self):
        for b in ("AQ==", "AQ=", "AR", "A", "-_", "A Q", 5):
            with self.assertRaises(BeaconRefused) as cm:
                bb.from_dag_json({"/": {"bytes": b}})
            self.assertEqual(cm.exception.reason, "bad_bytes", b)
        self.assertEqual(bb.from_dag_json({"/": {"bytes": "AQ"}}), b"\x01")


class OneTextForEachValue(unittest.TestCase):
    """A CID, a JWS part and bytes have one text each: bits left over, a cut varint, a length that base64 cannot have
    are refused with their reason, never a traceback (mechanical mutants of 2026-12-19 lived on these lines)."""
    B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    def test_cid_forms(self):
        good = STRAND["cid"]
        b32 = lambda r: "b" + base64.b32encode(r).decode().rstrip("=").lower()  # noqa: E731
        alphabet = "abcdefghijklmnopqrstuvwxyz234567"
        last = alphabet.index(good.text[-1])
        self.assertEqual(len(good.raw) * 8 % 5, 4)                     # one bit of the last letter is left over
        other = good.text[:-1] + alphabet[last ^ 1]
        self.assertEqual(base64.b32decode(other[1:].upper() + "==="), good.raw)   # the same bytes ...
        for name, value, reason in (("bits left over set", other, "bad_cid"),          # ... a second text
                                    ("varint cut", b32(bytes([1, 0x71, 0x94])), "bad_cid"),
                                    ("varint of ten bytes", b32(bytes([1, 0x71]) + b"\x81" * 9 + b"\x01\x20" + bytes(32)),
                                     "bad_cid"),
                                    ("varint of nine bytes", b32(bytes([1, 0x71]) + b"\x81" * 8 + b"\x01\x40"),
                                     "hash_not_allowed"),
                                    ("0x80 0x00", b32(bytes([1, 0x71, 0x80, 0x00, 0x16])), "bad_cid"),
                                    ("hash code 0", b32(bytes([1, 0x71, 0x00, 32]) + bytes(32)), "hash_not_allowed")):
            with self.assertRaises(BeaconRefused, msg=name) as cm:
                parse_cid(value)
            self.assertEqual(cm.exception.reason, reason, name)
            self.assertEqual(str(cm.exception), reason + " at cid", name)   # the field, not the value

    def test_jws_parts(self):
        s = verify_strand(text(STRAND))
        h, p, sig = STRAND["data"]["signature"].split(".")
        payload = bb.multihash(0x14, bb.dag_cbor(STRAND["data"]["content"]))
        self.assertEqual(len(sig) % 4, 2)                                # 256 bytes: four bits left over
        other = sig[:-1] + self.B64U[self.B64U.index(sig[-1]) ^ 1]
        self.assertEqual(base64.urlsafe_b64decode(other + "=="), base64.urlsafe_b64decode(sig + "=="))
        for name, token in (("bits left over set", ".".join((h, p, other))), ("signature of 4k+1 letters", ".".join(
                (h, p, sig + "AAA"))), ("header 4k+1", ".".join(("AAAAA", p, sig))),
                            ("a character outside", ".".join((h, p, sig[:-2] + "+/")))):
            with self.assertRaises(BeaconRefused, msg=name) as cm:
                bb._check_jws(token, s.key, payload, "w")
            self.assertEqual(cm.exception.reason, "bad_jws", name)
        bb._check_jws(".".join((h, p, sig)), s.key, payload, "w")          # control: the record as it is
        # the same change in a record served by the API, CID made again
        data = dict(STRAND["data"], signature=".".join((h, p, other)))
        _refuse(self, "bad_jws", lambda: verify_strand(text({"cid": cid_of(data), "data": data})))

    def test_a_cid_inside_the_data(self):
        # DAG-CBOR of a CID: tag 42 over a byte string (major type 2) of 0x00 + the CID, written out here
        c = STRAND["cid"]
        self.assertEqual(bb.dag_cbor(c).hex(), "d82a5845" + "00" + c.raw.hex())
        self.assertEqual(bb.dag_cbor([c])[:5].hex(), "81d82a5845")

    def test_key_n(self):
        n = int_b64u(KEY[0])
        raw = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
        for name, value in (("not base64url", n[:-1] + "+"), ("empty", ""), ("leading zero byte", b64u(b"\x00" + raw)),
                            ("even", int_b64u(KEY[0] + 1)), ("2047 bits", int_b64u(KEY[0] >> 1 | 1)),
                            ("8193 bits", int_b64u(1 << 8192 | 1)), ("4 194 304 bits", int_b64u(1 << 4194303 | 1))):
            st = seal(strand_content(key={"alg": "RS256", "e": "AQAB", "kty": "RSA", "n": value}), KEY)
            _refuse(self, "key", lambda: verify_strand(text(st)), name)
        most = (1 << 8191 | 1, 0)   # 8192 bits: read, and the signature (not this key's) refused
        st = seal(strand_content(rsa=most), KEY)
        _refuse(self, "bad_signature", lambda: verify_strand(text(st)), "8192 bits")

    def test_signature_size_and_value(self):
        n = KEY[0]
        k = (n.bit_length() + 7) // 8
        for i in range(200):        # a record whose s + n still has k bytes (about 2 in 7 of them, with this key)
            st = seal(strand_content(meta={"name": "test %d" % i}), KEY)
            h, p, sig = st["data"]["signature"].split(".")
            raw = base64.urlsafe_b64decode(sig + "==")
            if int.from_bytes(raw, "big") + n < 1 << (8 * k):
                break
        s = verify_strand(text(st))
        payload = bb.multihash(0x14, bb.dag_cbor(st["data"]["content"]))
        plus_n = int.from_bytes(raw, "big") + n
        self.assertEqual(pow(plus_n, 65537, n), pow(int.from_bytes(raw, "big"), 65537, n))   # the same value mod n
        for name, value in (("one byte more", b"\x00" + raw), ("one byte less", raw[1:]),
                            ("s + n, same length", plus_n.to_bytes(k, "big"))):
            with self.assertRaises(BeaconRefused, msg=name) as cm:
                bb._check_jws(".".join((h, p, b64u(value))), s.key, payload, "w")
            self.assertEqual(cm.exception.reason, "bad_signature", name)

    def test_the_cid_of_the_record(self):
        for value in ("bafy", {"/": {"bytes": "AQ"}}, 5, None, [STRAND["cid"].text]):
            doc = json.loads(text(STRAND))
            doc["cid"] = value
            with self.assertRaises(BeaconRefused) as cm:
                verify_strand(json.dumps(doc))
            self.assertIn(cm.exception.reason, ("bad_cid", "reserved_slash"), value)

    def test_links_radix(self):
        for radix, ok in ((0, True), (1, False), (2, True), (256, True), (257, False), (-1, False)):
            st = seal(strand_content(links_radix=radix), KEY)
            if ok:
                self.assertEqual(verify_strand(text(st)).links_radix, radix)
            else:
                _refuse(self, "integer_range", lambda: verify_strand(text(st)), radix)

    def test_bytes_lengths(self):
        self.assertEqual(bb.from_dag_json({"/": {"bytes": "AAECAwQFBg"}}), bytes(range(7)))   # 10 letters
        for b in ("AAAAA", "AAAAAAAAA"):
            with self.assertRaises(BeaconRefused) as cm:
                bb.from_dag_json({"/": {"bytes": b}})
            self.assertEqual(cm.exception.reason, "bad_bytes", b)


def _varint(n):
    out = b""
    while True:
        if n < 0x80:
            return out + bytes([n])
        out += bytes([n & 0x7F | 0x80])
        n >>= 7


def _refuse(test, reason, fn, msg=""):
    with test.assertRaises(BeaconRefused, msg=msg) as cm:
        fn()
    test.assertEqual(cm.exception.reason, reason, msg)
    test.assertIn(cm.exception.reason, REASONS)


class ClosedStrand(unittest.TestCase):
    """Each change re-signed and re-hashed: the closed rule refuses it, not the hash."""

    def check(self, content, reason, header=b'{"alg":"RS256"}', key=KEY):
        _refuse(self, reason, lambda: verify_strand(text(seal(content, key, header))), repr(content)[:80])

    def test_unknown_and_missing_keys(self):
        for k in ("kid", "specification2", "/x", ""):
            self.check(strand_content(**{k: "x"}), "unknown_key")
            c = strand_content()
            c["key"] = dict(c["key"], **{k: "x"})
            self.check(c, "unknown_key")
        for k in strand_content():
            c = strand_content()
            del c[k]
            self.check(c, "missing_key")
        for k in ("alg", "e", "kty", "n"):
            c = strand_content()
            del c["key"][k]
            self.check(c, "missing_key")

    def test_types_and_values(self):
        cases = [({"specification": "twine/2.0.x"}, "specification"),
                 ({"specification": "twine/1.0.x/../1.0.x"}, "specification"),
                 ({"specification": 1}, "specification"), ({"links_radix": "32"}, "wrong_type"),
                 ({"links_radix": True}, "wrong_type"), ({"links_radix": 32.0}, "wrong_type"),
                 ({"links_radix": -1}, "integer_range"), ({"meta": []}, "wrong_type"), ({"source": None}, "wrong_type"),
                 ({"mixins": {}}, "wrong_type"), ({"key": "k"}, "wrong_type")]
        for over, reason in cases:
            self.check(strand_content(**over), reason)
        for field, value, reason in (("kty", "EC", "key"), ("alg", "ES256", "alg_not_allowed"),
                                     ("alg", "HS256", "alg_not_allowed"), ("alg", "none", "alg_not_allowed"),
                                     ("e", "Aw", "key"), ("e", "AAEAAQ", "key"), ("n", "AA" + int_b64u(KEY[0]), "key"),
                                     ("n", int_b64u(make_key(3, 1024)[0]), "key"), ("e", 65537, "wrong_type")):
            c = strand_content()
            c["key"][field] = value
            self.check(c, reason)

    def test_jws(self):
        for header, reason in ((b'{"alg":"RS256","kid":"1"}', "bad_jws"),
                               (b'{"alg":"RS256","crit":["b64"],"b64":false}', "bad_jws"),
                               (b'{"alg":"none"}', "alg_not_allowed"), (b'{"alg":"HS256"}', "alg_not_allowed"),
                               (b'{"alg":"RS256","alg":"RS256"}', "bad_jws"), (b'["RS256"]', "bad_jws"), (b"xx", "bad_jws")):
            self.check(strand_content(), reason, header=header)
        self.check(strand_content(), "bad_signature", key=OTHER)
        good = STRAND["data"]["signature"]
        h, p, s = good.split(".")
        for sig, reason in ((h + "." + p, "bad_jws"), (good + ".", "bad_jws"),
                            (h + "." + b64u(b"\x14\x40" + bytes(64)) + "." + s, "payload_mismatch"),
                            (h + "." + p + "." + s[:-2], "bad_signature"), (h + "." + p + "." + s + "AA", "bad_signature"),
                            (h + "=." + p + "." + s, "bad_jws"),
                            (h + "." + p + "." + b64u(KEY[0].to_bytes(256, "big")), "bad_signature"),
                            (7, "wrong_type")):
            data = {"content": STRAND["data"]["content"], "signature": sig}
            _refuse(self, reason, lambda: verify_strand(text({"cid": cid_of(data) if isinstance(sig, str) else STRAND["cid"],
                                                                  "data": data})), str(sig)[:40])

    def test_pinned(self):
        _refuse(self, "not_pinned", lambda: verify_strand(text(STRAND), pinned=RUN[0]["cid"].text))
        _refuse(self, "bad_cid", lambda: verify_strand(text(STRAND), pinned="x"))


class ClosedTixel(unittest.TestCase):
    def setUp(self):
        self.s = verify_strand(text(STRAND))

    def content(self, **over):
        c = copy.deepcopy(RUN[2]["data"]["content"])
        c.update(over)
        return c

    def check(self, content, reason, key=KEY):
        _refuse(self, reason, lambda: verify_tixel(text(seal(content, key)), self.s), repr(content)[:80])

    def test_keys(self):
        for k in ("specification", "x", ""):
            self.check(self.content(**{k: "twine/1.0.x"}), "unknown_key")
        self.check(self.content(**{"/": "twine/1.0.x"}), "reserved_slash")
        for k in ("chain", "index", "links", "mixins", "payload", "source"):
            c = self.content()
            del c[k]
            self.check(c, "missing_key")
        other = verify_strand(text(seal(strand_content(source="b"), KEY)))
        m = {"chain": other.cid, "value": RUN[0]["cid"]}
        self.check(self.content(mixins=[dict(m, extra=1)]), "unknown_key")
        self.check(self.content(mixins=[{"chain": other.cid}]), "missing_key")
        self.check(self.content(mixins=[m, dict(m)]), "mixin")
        self.check(self.content(mixins=[{"chain": STRAND["cid"], "value": RUN[0]["cid"]}]), "mixin")
        self.check(self.content(mixins=[{"chain": "x", "value": RUN[0]["cid"]}]), "wrong_type")
        self.assertEqual(verify_tixel(text(seal(self.content(mixins=[m]), KEY)), self.s).mixins[0]["chain"], other.cid)

    def test_values(self):
        for over, reason in (({"index": "2"}, "wrong_type"), ({"index": True}, "wrong_type"), ({"index": 2.0}, "wrong_type"),
                             ({"index": -1}, "integer_range"), ({"index": 2 ** 32}, "integer_range"),
                             ({"links": []}, "links"), ({"links": ["x"]}, "links"), ({"links": {}}, "wrong_type"),
                             ({"index": 0}, "links"), ({"source": 1}, "wrong_type"), ({"chain": "x"}, "wrong_type"),
                             ({"chain": RUN[0]["cid"]}, "wrong_chain")):
            self.check(self.content(**over), reason)
        self.check(self.content(), "bad_signature", key=OTHER)
        _refuse(self, "wrong_type", lambda: verify_tixel(text(RUN[0]), "strand"))

    def test_run(self):
        t = [text(r) for r in RUN]
        for bad in ([t[0], t[2]], [t[1], t[0]], [t[0], t[0]], [t[0], t[1], t[3]]):
            _refuse(self, "sequence", lambda: verify_run(self.s, bad))
        fork = seal(dict(RUN[1]["data"]["content"], payload={"fork": True}), KEY)
        _refuse(self, "sequence", lambda: verify_run(self.s, [t[0], text(fork), t[2]]))
        self.assertEqual(len(verify_run(self.s, t)), 4)


class Generated(unittest.TestCase):
    """Generated changes of the text: never accepted unless equal to the original, never another exception."""

    def test_byte_changes_and_cuts(self):
        rnd = random.Random(20261218)
        s = verify_strand(text(STRAND))
        for record, fn in ((STRAND, lambda x: verify_strand(x)), (RUN[1], lambda x: verify_tixel(x, s))):
            src = text(record).encode()
            seen, accepted = set(), 0
            for _ in range(600):
                b = bytearray(src)
                kind = rnd.randrange(4)
                if kind == 0:
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                elif kind == 1:
                    del b[rnd.randrange(len(b)):]
                elif kind == 2:
                    i = rnd.randrange(len(b))
                    b[i:i] = bytes([rnd.randrange(256)])
                else:
                    i = rnd.randrange(len(b))
                    del b[i]
                if bytes(b) == src:
                    continue
                try:
                    fn(bytes(b))
                except BeaconRefused as e:
                    seen.add(e.reason)
                    self.assertNotIn(record["cid"].text[5:25], str(e))
                    self.assertRegex(str(e), r"\A[a-z_]+( at [a-z.]+(\[\d+\])?(\.[a-z_]+)*)?\Z")
                    continue
                # accepted: only a change of the JSON text that leaves the same value (whitespace) may be
                self.assertEqual(json.loads(bytes(b)), json.loads(src), "accepted a changed record")
                accepted += 1
            self.assertGreaterEqual(len(seen), 3)

    def test_new_key_at_every_level_and_duplicates(self):
        doc = to_dag_json(RUN[1])
        paths = [[], ["data"], ["data", "content"], ["data", "content", "payload"], ["cid"]]
        s = verify_strand(text(STRAND))
        for path in paths:
            d = copy.deepcopy(doc)
            node = d
            for p in path:
                node = node[p]
            node["new"] = 1
            with self.assertRaises(BeaconRefused):
                verify_tixel(json.dumps(d), s)
        raw = text(RUN[1])
        dup = raw.replace('"index": 1', '"index": 1, "index": 1')
        self.assertNotEqual(dup, raw)
        _refuse(self, "json", lambda: verify_tixel(dup, s))
        for bad in ("", "[]", "null", '{"cid": 1}', "﻿" + raw, raw + " x", raw.replace("1", "NaN", 1)):
            with self.assertRaises(BeaconRefused):
                verify_tixel(bad, s)


REAL_SHA256 = {   # records of random.colorado.edu/api read on 2026-12-18 (not in this repository)
    "strand_curbyq.json": "d6d9c957a446240be9184ce4e6af8c7b916f0ab289896693cada2b583af984ce",
    "q_84644.json": "fe3d86ccda64633b2325f3c3aa1287babad58b1398eabc0c1e8e87e5ab9b0cf9",
    "q_84645.json": "289080ef4630813f268255932263034d99f4b75d3ab66ea45558a393b6438327",
    "q_84646.json": "58341e8c7e8bc98bc3c8c01e7961abb7bad74a80891576277d38ee9a873ab622",
    "q_84647.json": "23d8fea17aa3bcbd9cc72c45df8a752ae95c213307b5974f5ed22b7da89ebb4a",
}


@unittest.skipUnless(os.environ.get("NUCLEO_TWINE_VECTORS"), "NUCLEO_TWINE_VECTORS not set: records of the beacon not here")
class RealRecords(unittest.TestCase):
    def test_curby_q(self):
        folder = os.environ["NUCLEO_TWINE_VECTORS"]
        rd = lambda f: open(os.path.join(folder, f), "rb").read()  # noqa: E731
        for name, digest in REAL_SHA256.items():
            self.assertEqual(hashlib.sha256(rd(name)).hexdigest(), digest, name)
        s = verify_strand(rd("strand_curbyq.json"), pinned=bb.CURBY_CHAINS["CURBy-Q"])
        run = verify_run(s, [rd("q_%d.json" % i) for i in (84644, 84645, 84646, 84647)])
        self.assertEqual(run[-1].index, 84647)
        changed = rd("q_84646.json").replace(b"2025-08-22T19:42:38.156Z", b"2025-08-22T19:42:38.157Z")
        self.assertNotEqual(changed, rd("q_84646.json"))
        _refuse(self, "cid_mismatch", lambda: verify_tixel(changed, s))


if __name__ == "__main__":
    unittest.main()
