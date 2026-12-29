# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "Evidence records": records built here from the text of RFC 4998, with time-stamps that are only read, not
signed: `Clock` stands for the check of a token and knows by heart those it made.
test_rfc3161.py has the ones of openssl."""
import hashlib
import itertools
import random
import unittest
from unittest import mock

import _common  # noqa: F401
from nucleo import evidence_record as E
from nucleo import openssl as O
from nucleo import rfc3161 as T
from test_token_time import integer, tlv, tst

OID = {"sha224": "608648016503040204", "sha256": "608648016503040201", "sha384": "608648016503040202",
       "sha512": "608648016503040203", "sha3_256": "608648016503040208", "sha3_384": "608648016503040209",
       "sha3_512": "60864801650304020a", "sha1": "2b0e03021a", "md5": "2a864886f70d0205", "sha512_256": "608648016503040206"}
NOW = 1798761600   # 2027-01-01T00:00:00Z
DATA = [b"first", b"second"]


def alg(name, tag=0x30, params=b""):
    return tlv(tag, tlv(0x06, bytes.fromhex(OID[name])) + params)


def h(name, data):
    return hashlib.new(name, data).digest()


def when(seconds):
    d = O.datetime.datetime(1970, 1, 1) + O.datetime.timedelta(seconds=seconds)
    return d.strftime("%Y%m%d%H%M%SZ").encode()


class Clock:
    """Time-stamps, and the check that knows them: `says` maps a token to its answer, a pair or a function of the time"""

    def __init__(self):
        self.says, self.imprint, self.asked = {}, {}, []

    def token(self, name, imprint, at, says=("verified", ""), n=7):
        head = [integer(1), tlv(0x06, b"\x2a\x03"), tlv(0x30, alg(name) + tlv(0x04, imprint)), integer(n)]
        whole = tst(when(at), head=head)
        token = whole[whole.index(b"\x30\x03\x02\x01\x00") + 5:]
        self.says[token], self.imprint[token] = says, (name, imprint)
        return token

    def __call__(self, token, name, imprint, at):
        self.asked.append((token, at))
        assert self.imprint.get(token) in (None, (name, imprint)), "asked for another imprint"
        says = self.says.get(token, ("violated", "signature"))
        return says(at) if callable(says) else says


def stamp(token, name=None, lists=(), attributes=b""):
    tree = tlv(0xA2, b"".join(tlv(0x30, b"".join(tlv(0x04, v) for v in one)) for one in lists)) if lists else b""
    return tlv(0x30, (alg(name, 0xA0) if name else b"") + attributes + tree + token)


def record(chains, names, version=b"\x01", head=b""):
    """chains: a list of lists of ArchiveTimeStamp"""
    return tlv(0x30, tlv(0x02, version) + tlv(0x30, b"".join(alg(n) for n in names)) + head
               + tlv(0x30, b"".join(tlv(0x30, b"".join(c)) for c in chains)))


def root(name, lists):
    """RFC 4998 4.3 step 3 as its text has it, on a first list of several values; one alone is the document's hash"""
    value = lists[0][0] if len(lists[0]) == 1 else h(name, b"".join(sorted(lists[0])))
    for one in lists[1:]:
        value = h(name, b"".join(sorted([*one, value])))
    return value


def renewed(name, data, chains):
    return h(name, h(name, data) + h(name, tlv(0x30, b"".join(tlv(0x30, b"".join(c)) for c in chains))))


def objects(data=DATA):
    return [E.digest_of_bytes(d) for d in data]


class Sample:
    """A record of the kinds of 5.1: chain 0 of `first` with a renewal of the time-stamp, chain 1 of `second`"""

    def __init__(self, first="sha256", second="sha512", data=DATA, extra=(), start=NOW - 9000, rng=None):
        self.clock = Clock()
        rng = rng or random.Random(1)
        leaves = sorted([h(first, d) for d in data] + list(extra))
        self.lists = [leaves] + [sorted(rng.randbytes(len(leaves[0])) if hasattr(rng, "randbytes") else
                                        bytes(rng.getrandbits(8) for _ in leaves[0]) for _ in range(rng.randint(1, 3)))
                                 for _ in range(rng.randint(0, 3))]
        self.t0 = self.clock.token(first, root(first, self.lists), start)
        self.s0 = stamp(self.t0, first, self.lists)
        self.t1 = self.clock.token(first, h(first, self.t0), start + 1000)
        self.s1 = stamp(self.t1)
        again = sorted(renewed(second, d, [[self.s0, self.s1]]) for d in data)
        self.t2 = self.clock.token(second, root(second, [again]), start + 2000)
        self.s2 = stamp(self.t2, second, [again] if len(again) > 1 else ())
        self.again, self.names, self.start, self.data = again, [first, second], start, data
        self.chains = [[self.s0, self.s1], [self.s2]]
        self.der = record(self.chains, self.names)


class Base(unittest.TestCase):
    def ask(self, der, clock, data=DATA, now=NOW):
        got = E.verify_record(der, objects(data), clock, now)
        want = "violated" if got["violations"] else "not_established" if got["missing"] else "verified"
        self.assertEqual(got["outcome"], want)
        self.assertLessEqual({v[0] for v in got["violations"]}, set(E.VIOLATIONS))
        self.assertLessEqual({v[0] for v in got["missing"]}, set(E.MISSING))
        self.assertLessEqual({v[0] for v in got["remarks"]}, set(E.REMARKS))
        self.assertEqual(got["time"] is not None, got["outcome"] == "verified")
        return got

    def want(self, der, clock, violations=(), missing=(), **more):
        got = self.ask(der, clock, **more)
        self.assertEqual([[v[:2] for v in got[k]] for k in ("violations", "missing")], [list(violations), list(missing)])
        return got


S0, S1, S2 = "chain[0].stamp[0]", "chain[0].stamp[1]", "chain[1].stamp[0]"


class Verify(Base):
    def test_records_of_every_shape(self):
        rng = random.Random(4998)
        for i in range(150):
            first, second = rng.choice(E.NEW_HASHES), rng.choice(["sha512", "sha3_256"])
            data = [b"%d.%d" % (i, k) for k in range(rng.randint(1, 4))]
            extra = [h(first, b"other%d" % k) for k in range(rng.randint(0, 3))]
            s = Sample(first, second, data, extra, rng=rng)
            if first == second:
                s.der = record(s.chains, [first])
            got = self.want(s.der, s.clock, data=data)
            self.assertEqual((got["remarks"], got["other_hashes"]), ([], len(extra)))
            self.assertEqual(got["time"].gen_time, s.start * 10 ** 6)
            self.assertEqual([(e["chain"], e["stamp"]) for e in got["stamps"]], [(0, 0), (0, 1), (1, 0)])
            self.assertLessEqual({e["hash"] for e in got["stamps"]}, set(E.HASHES.values()))   # names, not OIDs
            # one object of the group alone, and an object that is none of them
            self.assertEqual(self.ask(s.der, s.clock, data=data[:1])["outcome"], "verified")
            self.want(s.der, s.clock, [("object", S0), ("hash_tree_renewal", S2)], data=data + [b"stranger"])

    def test_5_3_each_time_stamp_at_the_time_of_the_next(self):
        s = Sample()
        self.want(s.der, s.clock)
        a, b, c = s.start, s.start + 1000, s.start + 2000
        self.assertEqual(s.clock.asked, [(s.t2, NOW), (s.t2, c), (s.t1, c), (s.t1, b), (s.t0, b), (s.t0, a)])
        # valid until the next one and no longer: the record holds; valid until just before it: it does not
        for end0, end1, missing in ((b, c, []), (b - 1, c, [("token", S0)]), (b, c - 1, [("token", S1), ("token", S0)])):
            s.clock.says[s.t0] = lambda at, e=end0: ("verified", "") if at <= e else ("not_established", "path")
            s.clock.says[s.t1] = lambda at, e=end1: ("verified", "") if at <= e else ("not_established", "path")
            self.want(s.der, s.clock, missing=missing)
        # not yet valid at its own genTime: openssl does not compare the two
        s = Sample()
        s.clock.says[s.t1] = lambda at: ("verified", "") if at > b else ("not_established", "path")
        s.clock.says[s.t0] = lambda at: ("verified", "") if at <= c else ("not_established", "path")
        self.want(s.der, s.clock, missing=[("token_at_gen_time", S1), ("token", S0)])

    def test_a_time_stamp_that_does_not_hold_the_one_before_gives_it_no_time(self):
        """a later token, itself valid, over something else: the one before is checked now, not at that time"""
        s = Sample()
        other = s.clock.token("sha256", h("sha256", b"something else"), s.start + 1000)
        s.clock.asked.clear()
        self.want(record([[s.s0, stamp(other)]], ["sha256"]), s.clock, [("time_stamp_renewal", S1)])
        self.assertIn((s.t0, NOW), s.clock.asked)
        self.assertNotIn((s.t0, s.start + 1000), s.clock.asked)
        # without the data nothing ties a hash-tree renewal to the chain before it
        s.clock.asked.clear()
        self.want(s.der, s.clock, missing=[("no_object", "objects")], data=[])
        self.assertIn((s.t1, NOW), s.clock.asked)
        self.assertIn((s.t0, s.start + 1000), s.clock.asked)   # a renewal of the time-stamp needs none

    def breaks(self):
        """name -> (record, clock, data, now, violations, missing): one defect each"""
        def case(violations=(), missing=(), der=None, data=DATA, now=NOW, sample=None):
            s = sample or Sample()
            return (der(s) if der else s.der), s.clock, data, now, list(violations), list(missing)

        def says(token, answer):
            s = Sample()
            s.clock.says[getattr(s, token)] = answer
            return s

        def tree(s, lists):
            return record([[stamp(s.t0, "sha256", lists), s.s1], [s.s2]], s.names)
        z = b"\0" * 32
        yield "root", case([("root", S0)] + [("hash_tree_renewal", S2)] * 2, der=lambda s: tree(s, [*s.lists, [z]]))
        yield "object", case([("object", S0), ("hash_tree_renewal", S2)], data=[DATA[0], b"changed"])
        yield "renewal", case([("time_stamp_renewal", S1)] + [("hash_tree_renewal", S2)] * 2, der=lambda s: record(
            [[s.s0, stamp(s.clock.token("sha256", z, s.start + 1000))], [s.s2]], s.names))
        yield "tree renewal", case([("hash_tree_renewal", S2)] * 2, der=lambda s: record(
            [[s.s0, s.s1], [stamp(s.clock.token("sha512", z * 2, s.start + 2000), "sha512")]], s.names))
        yield "chain dropped", case([("object", S0)] * 2, der=lambda s: record([s.chains[1]], ["sha512"]))
        yield "chains swapped", case([("object", S0)] * 2 + [("hash_tree_renewal", S2)] * 2 + [("order", S0)],
                                     der=lambda s: record(s.chains[::-1], s.names))
        yield "false signature", case([("token", S1)], sample=says("t1", ("violated", "signature")))
        yield "no anchor", case(missing=[("token", S1)], sample=says("t1", ("not_established", "no_trust_anchor")))
        yield "order in a chain", case([("order", S0)], der=lambda s: record(
            [[s.s0, stamp(s.clock.token("sha256", h("sha256", s.t0), s.start - 1))]], ["sha256"]))
        yield "future", case(missing=[("future", S2), ("future", S1)], now=Sample().start + 999)

    def test_one_defect(self):
        for name, (der, clock, data, now, violations, missing) in self.breaks():
            with self.subTest(name):
                self.want(der, clock, violations, missing, data=data, now=now)

    def test_a_violation_is_never_hidden_by_a_missing_proof(self):
        """every proven defect, with each way the rest is not established"""
        for name, (der, clock, data, now, violations, _) in self.breaks():
            if not violations:
                continue
            for answer in ("no_trust_anchor", "path", "not_run"):
                for token, said in list(clock.says.items()):
                    if said[0] == "verified":
                        clock.says[token] = ("not_established", answer)
                got = self.ask(der, clock, data=data, now=now)
                self.assertEqual(got["outcome"], "violated", (name, answer))
                self.assertEqual([v[:2] for v in got["violations"]], violations, name)
                self.assertTrue(got["missing"], name)

    def test_the_hash_of_a_chain(self):
        s = Sample()
        # another hash inside a chain (5.2: "the same hash algorithm")
        t = s.clock.token("sha384", h("sha384", s.t0), s.start + 1000)
        self.want(record([[s.s0, stamp(t)]], ["sha256", "sha384"]), s.clock, [("chain_hash", S1)])
        # digestAlgorithm that is not the imprint's
        self.want(record([[stamp(s.t0, "sha3_256", s.lists)]], ["sha3_256"]), s.clock,
                  [("imprint_algorithm", S0), ("root", S0), ("object", S0), ("object", S0)])
        # SHA-1 and MD5 prove nothing on any day; SHA-512/256 is not computed here
        for name, why in (("sha1", "hash_weak"), ("md5", "hash_weak"), ("sha512_256", "hash_unknown")):
            c = Clock()
            t = c.token(name, b"x" * {"sha1": 20, "md5": 16}.get(name, 32), s.start)
            for der in (record([[stamp(t, name)]], [name]), record([[stamp(t)]], [name])):
                got = self.want(der, c, missing=[(why, S0)])
                detail = {"sha1": "SHA-1", "md5": "MD5"}.get(name, "2.16.840.1.101.3.4.2.6")
                self.assertEqual((got["missing"][0][2], got["stamps"][0]["token"]), (detail, ("not_established", "hash")))
            self.assertEqual(c.asked, [])

    def test_the_day_of_a_hash(self):
        """SHA-224: until the day of registry.KEY_SIZES, then only for what a renewal kept in time"""
        until = E.key_size_until("SHA-224", 224)
        late = int((O.datetime.datetime.fromisoformat(until) - O.datetime.datetime(1970, 1, 1)).total_seconds())
        self.assertEqual((T.day_of(late), T.day_of(late - 1) < until), (until, True))
        one = Clock()
        der = record([[stamp(one.token("sha224", h("sha224", b"a"), NOW), "sha224")]], ["sha224"])
        self.want(der, one, data=[b"a"], now=NOW)        # genTime is now: not the future
        self.want(der, one, data=[b"a"], now=late - 1)
        self.want(der, one, missing=[("hash_day", "chain[0]")], data=[b"a"], now=late)
        s = Sample("sha224", start=NOW)
        self.want(s.der, s.clock, now=late)
        s = Sample("sha224", start=late - 2000)          # the next chain at the first second of that day
        self.want(s.der, s.clock, missing=[("hash_day", "chain[0]")], now=late + 9000)
        s = Sample("sha224", start=late)
        self.want(s.der, s.clock, missing=[("hash_day", "chain[0]")], now=late + 9000)

    def test_what_is_said_and_decides_nothing(self):
        s = Sample(extra=[b"\x01" * 32])
        turned = [s.lists[0][::-1], *s.lists[1:]]
        got = self.want(record([[stamp(s.t0, "sha256", turned)]], ["sha256"]), s.clock)
        self.assertEqual(got["remarks"], [("list_order", S0, "")])
        for names in (["sha256"], ["sha256", "sha512", "sha384"], ["sha256", "sha256", "sha512"]):
            got = self.want(record(s.chains, names), s.clock)
            self.assertEqual(got["remarks"], [("digest_algorithms", "digestAlgorithms", "")])
        # an algorithm not known here may have a parameter; one more element is refused, below
        listed = tlv(0x30, alg("sha256") + tlv(0x30, tlv(0x06, b"\x2a") + tlv(0x30, b"")))
        der = tlv(0x30, integer(1) + listed + tlv(0x30, tlv(0x30, s.s0)))
        self.assertEqual(E.read_record(der).digest_algorithms[1], "1.2")
        infos = tlv(0xA0, tlv(0x30, tlv(0x06, b"\x2a\x03") + tlv(0x31, integer(1))))
        closed = tlv(0xA1, tlv(0x06, b"\x2a\x04") + integer(1))
        got = self.want(record(s.chains, s.names, head=infos + closed), s.clock)
        self.assertEqual(got["remarks"], [("crypto_infos", "cryptoInfos", "1.2.3"),
                                          ("encryption_info", "encryptionInfo", "1.2.4")])
        attribute = tlv(0xA1, tlv(0x30, tlv(0x06, b"\x2a\x05") + tlv(0x31, b"")))
        got = self.want(record([[stamp(s.t0, "sha256", s.lists, attribute)]], ["sha256"]), s.clock)
        self.assertEqual(got["remarks"], [("attributes", S0, "1.2.5")])

    def test_the_order_of_erratum_7411(self):
        """the two hashes of 5.2 step 4 as written, and in binary order: both read, the second said"""
        seen = set()
        for i in range(20):
            data, s = [b"%d" % i], Sample(data=[b"%d" % i])
            pair = [h("sha512", data[0]), h("sha512", tlv(0x30, tlv(0x30, s.s0 + s.s1)))]
            t = s.clock.token("sha512", h("sha512", b"".join(sorted(pair))), s.start + 2000)
            got = self.want(record([s.chains[0], [stamp(t, "sha512")]], s.names), s.clock, data=data)
            self.assertEqual([r[0] for r in got["remarks"]], [] if pair == sorted(pair) else ["renewal_sorted"])
            seen.add(pair == sorted(pair))
        self.assertEqual(seen, {True, False})

    def test_digests_in_place_of_the_data(self):
        s = Sample()
        some = [lambda name, d=d: h(name, d) if name == "sha512" else None for d in DATA]
        got = E.verify_record(s.der, some, s.clock, NOW)
        self.assertEqual(got["outcome"], "not_established")
        self.assertEqual([m[:2] for m in got["missing"]], [("digest_not_given", S0)] * 2)
        for bad in ("00", b"short", bytearray(32)):
            with self.assertRaises(TypeError):
                E.verify_record(s.der, [lambda name, bad=bad: bad], s.clock, NOW)
        for now in (True, 1.0, -1, 253402300800):
            with self.assertRaises(ValueError):
                E.verify_record(s.der, objects(), s.clock, now)

    def test_a_time_stamp_of_another_kind(self):
        """4.1 allows other kinds than RFC 3161: not read, so nothing is established, and what is proven stays so"""
        s = Sample()
        other = tlv(0x30, tlv(0x06, b"\x2a\x06") + tlv(0xA0, tlv(0x30, integer(1))))
        self.want(record([[stamp(other, "sha256", s.lists)]], ["sha256"]), s.clock, missing=[("time_stamp_not_read", S0)])
        self.want(record([[stamp(other, "sha256", s.lists)]], ["sha256"]), s.clock, [("object", S0)],
                  [("time_stamp_not_read", S0)], data=[b"stranger"])
        self.want(record([[stamp(other)]], ["sha256"]), s.clock, missing=[("time_stamp_not_read", S0)])
        # without its digestAlgorithm nothing says its hash: before or after one that is read
        self.want(record([[s.s0, stamp(other)]], ["sha256"]), s.clock, missing=[("time_stamp_not_read", S1)])
        after = stamp(s.clock.token("sha256", h("sha256", other), s.start + 1))
        self.want(record([[stamp(other), after]], ["sha256"]), s.clock, missing=[("time_stamp_not_read", S0)])

    def test_the_edges_of_time(self):
        for at, now, missing in ((0, 0, []), (0, 253402300799, []), (-1, 5, [("token_at_gen_time", S0)]),
                                 (6, 5, [("future", S0)])):
            c = Clock()
            der = record([[stamp(c.token("sha256", h("sha256", b"a"), at))]], ["sha256"])
            self.want(der, c, missing=missing, data=[b"a"], now=now)
        c = Clock()                                       # two at the same second: "ascending" is not broken
        t = c.token("sha256", h("sha256", b"a"), 9)
        self.want(record([[stamp(t), stamp(c.token("sha256", h("sha256", t), 9))]], ["sha256"]), c, data=[b"a"])


def walk(der, at=0, end=None):
    """(start, end, start of the value) of every TLV, constructed ones entered"""
    end = len(der) if end is None else end
    while at < end:
        n, v = der[at + 1], at + 2
        if n & 0x80:
            k = n & 0x7F
            n, v = int.from_bytes(der[v:v + k], "big"), v + k
        yield at, v + n, v
        if der[at] & 0x20:
            yield from walk(der, v, v + n)
        at = v + n


def replace(der, start, end, new):
    """`der` with the TLV at start..end replaced by `new`, every length above it made right again"""
    def go(at, stop):
        out, done = b"", False
        while at < stop:
            n, v = der[at + 1], at + 2
            if n & 0x80:
                k = n & 0x7F
                n, v = int.from_bytes(der[v:v + k], "big"), v + k
            if (at, v + n) == (start, end) and not done:
                out, done = out + new, True
            elif at < start and end <= v + n:
                out += tlv(der[at], go(v, v + n))
            else:
                out += der[at:v + n]
            at = v + n
        return out
    return go(0, len(der))


class Closed(Base):
    """nothing that is not the record made above is `verified` without a remark that says what differs, but three: the record
    as it was before its last renewal (nothing in RFC 4998 says that a later one was there), digestAlgorithms in another
    order (no order is defined), and the last digestAlgorithm left out (4.1: it is then the time-stamp's)"""

    def judge(self, der, s, msg):
        got = self.ask(der, s.clock)
        same = [record([s.chains[0], [last]], names) for last in (s.s2, stamp(s.t2, None, [s.again]))
                for names in (s.names, s.names[::-1])]
        if got["outcome"] == "verified" and der not in same + [record(s.chains[:1], s.names[:1])]:
            self.assertTrue(got["remarks"], msg)
        return got["outcome"]

    def test_every_octet(self):
        s = Sample()
        self.assertEqual(self.ask(s.der, s.clock)["outcome"], "verified")
        self.assertEqual(self.ask(record(s.chains[:1], s.names[:1]), s.clock)["outcome"], "verified")
        seen = set()
        for i in range(len(s.der)):
            for new in {s.der[i] ^ 1, s.der[i] ^ 0x80, 0, 0xFF} - {s.der[i]}:
                seen.add(self.judge(s.der[:i] + bytes([new]) + s.der[i + 1:], s, (i, new)))
            seen.add(self.judge(s.der[:i], s, i))
        for more in (b"\0", b"\x05\x00", s.der):
            self.want(s.der + more, s.clock, *(([], [("not_der", "EvidenceRecord")]) if more == b"\0" else
                                               ([("shape", "EvidenceRecord")], [])))
        self.assertEqual(seen, {"verified", "violated", "not_established"})   # the first: a list of algorithms that differs

    def test_every_element(self):
        """each element dropped, doubled, swapped with the next, emptied, or an unknown one put before it"""
        s = Sample()
        every = list(walk(s.der))
        self.assertGreater(len(every), 60)
        for k, (a, b, _) in enumerate(every):
            one = s.der[a:b]
            changed = [b"", one + one, tlv(one[0], b""), b"\x05\x00" + one, tlv(0x8F, b"x") + one, one + tlv(0xA5, b""),
                       bytes([one[0] ^ 0x20]) + one[1:], tlv(0x30, one)]
            for j, new in enumerate(changed):
                if new != one:
                    self.judge(replace(s.der, a, b, new), s, (k, j))
            after = [e for e in every if e[0] == b]
            if after and s.der[b:after[0][1]] != one:
                both = replace(replace(s.der, b, after[0][1], b""), a, b, s.der[b:after[0][1]] + one)
                self.judge(both, s, (k, "swap"))

    def test_pairs(self):
        rng, s = random.Random(5), Sample()
        every = list(walk(s.der))
        for i in range(1500):
            der = s.der
            for a, b, _ in sorted(rng.sample(every, 2), reverse=True):
                if b <= len(der):
                    one = s.der[a:b]
                    try:
                        new = [b"", one + one, tlv(one[0], b"\0"), tlv(rng.randrange(256) & 0xFE, one)]
                        der = replace(der, a, b, rng.choice(new))
                    except IndexError:
                        pass
            if der != s.der:
                self.judge(der, s, i)

    def test_shapes(self):
        s = Sample()
        seq, algs = tlv(0x30, tlv(0x30, s.s0)), tlv(0x30, alg("sha256"))
        info = tlv(0x30, tlv(0x06, b"\x2a\x03") + tlv(0x31, integer(2) + integer(1)))
        whole, tree = "EvidenceRecord", S0 + ".reducedHashtree"

        def cms(*parts):
            return record([[tlv(0x30, tlv(0x30, b"".join(parts)))]], ["sha256"])

        def attrs(*some):
            return record([[stamp(s.t0, None, (), tlv(0xA1, b"".join(some)))]], ["sha256"])
        kind, one = tlv(0x06, b"\x2a"), tlv(0xA0, tlv(0x30, b""))
        two = [tlv(0x30, tlv(0x06, bytes([n])) + tlv(0x31, b"")) for n in (0x2A, 0x2B)]
        unknown = tlv(0x30, kind + b"\x05\x00" * 2)
        long_oid = tlv(0x30, tlv(0x06, b"\x01" * (O.OID_OCTETS + 1)))
        for der, reason, where in (
                (b"", "shape", whole), (tlv(0x31, b""), "shape", whole), (tlv(0x30, b""), "shape", whole),
                (tlv(0x30, integer(1) + algs), "shape", whole), (tlv(0x30, integer(1) + algs + seq + seq), "shape", whole),
                (tlv(0x30, integer(1) + algs + tlv(0xA1, b"") + tlv(0xA0, b"") + seq), "shape", whole),
                (tlv(0x30, integer(1) + tlv(0x30, b"") + seq), "shape", "digestAlgorithms"),
                (tlv(0x30, integer(1) + algs + tlv(0x30, b"")), "shape", "archiveTimeStampSequence"),
                (tlv(0x30, integer(1) + algs + tlv(0x30, tlv(0x30, b""))), "shape", "chain[0]"),
                (record([[s.s0]], ["sha256"], head=tlv(0xA0, b"")), "shape", "cryptoInfos"),
                (record([[s.s0]], ["sha256"], head=tlv(0xA0, info)), "not_der", "cryptoInfos"),
                (record([[s.s0]], ["sha256"], head=tlv(0xA1, integer(1))), "shape", "encryptionInfo"),
                (record([[s.s0]], ["sha256"], head=tlv(0xA1, tlv(0x06, b"\x2a"))), "shape", "encryptionInfo"),
                (record([[s.s0]], ["sha256"], version=b"\x02"), "version", "version"),
                (record([[s.s0]], ["sha256"], version=b"\x00"), "version", "version"),
                # another version first: the fields it may have are not a wrong shape of this one
                (tlv(0x30, integer(2) + algs + seq + seq), "version", "version"),
                (tlv(0x30, integer(2) + integer(7)), "version", "version"), (tlv(0x30, integer(2)), "version", "version"),
                (record([[stamp(s.t0, "sha256", [[h("sha256", b"x")[:31]]])]], ["sha256"]), "hash_tree", tree),
                (record([[stamp(s.t0, "sha256", [[]])]], ["sha256"]), "shape", tree),
                (record([[tlv(0x30, alg("sha256", 0xA0, integer(1)) + s.t0)]], ["sha256"]), "algorithm",
                 S0 + ".digestAlgorithm"),
                (record([[tlv(0x30, alg("sha256", 0xA0) * 2 + s.t0)]], ["sha256"]), "shape", S0),
                (record([[tlv(0x30, tlv(0xA3, b"") + s.t0)]], ["sha256"]), "shape", S0),
                (tlv(0x30, integer(1) + tlv(0x31, alg("sha256")) + seq), "shape", whole),
                (tlv(0x30, integer(1) + algs + tlv(0x31, tlv(0x30, s.s0))), "shape", whole),
                (tlv(0x30, integer(1) + tlv(0x30, unknown) + seq), "algorithm", "digestAlgorithms"),
                (tlv(0x30, integer(1) + tlv(0x30, long_oid) + seq), "too_many", "digestAlgorithms"),
                (cms(kind), "shape", S0 + ".timeStamp"), (cms(kind, one, one), "shape", S0 + ".timeStamp"),
                (cms(kind, tlv(0x30, b"")), "shape", S0 + ".timeStamp"), (cms(one, one), "shape", S0 + ".timeStamp"),
                (cms(kind, tlv(0xA0, integer(1) * 2)), "shape", S0 + ".timeStamp"),
                (attrs(*two[::-1]), "not_der", S0 + ".attributes"), (attrs(tlv(0x30, kind)), "shape", S0 + ".attributes"),
                (attrs(tlv(0x30, kind + tlv(0x30, b""))), "shape", S0 + ".attributes"),
                (attrs(tlv(0x30, kind + tlv(0x31, b"") * 2)), "shape", S0 + ".attributes"),
                (record([[tlv(0x30, tlv(0xA0, kind) + tlv(0xA2, tlv(0x30, tlv(0x04, b""))) + s.t0)]], ["sha256"]),
                 "hash_tree", tree),
                (record([[tlv(0x30, s.t0 + s.t0)]], ["sha256"]), "shape", S0)):
            with self.assertRaises(E.RecordRefused, msg=where) as c:
                E.read_record(der)
            self.assertEqual((c.exception.reason, c.exception.where), (reason, where))
            self.assertEqual(str(c.exception), "%s: %s" % (reason, where))
            got = self.ask(der, s.clock)
            self.assertEqual(got["violations" if reason in E.MALFORMED else "missing"], [(reason, where, "")])
        null = record([[tlv(0x30, alg("sha256", 0xA0, b"\x05\x00") + s.s0[s.s0.index(b"\xa2", 4):])]], ["sha256"])
        self.want(null, s.clock)   # RFC 5754 2: "MUST accept" the NULL
        self.assertEqual(set(E.MALFORMED) & set(E.UNREAD), set())

    def test_bounds(self):
        """over a bound: not read, which is no proof against the record"""
        c = Clock()
        t = c.token("sha256", h("sha256", b"a"), NOW - 5)

        def missing(der, reason, where):
            self.want(der, c, missing=[(reason, where)], data=[b"a"])
        self.assertEqual((E.MAX_RECORD, E.MAX_STAMPS, E.MAX_LISTS), (16 << 20, 64, 64))
        missing(b"\x30" * (E.MAX_RECORD + 1), "size", "EvidenceRecord")
        der = record([[stamp(t)]], ["sha256"])
        with mock.patch.object(E, "MAX_RECORD", len(der)):
            self.want(der, c, data=[b"a"])
        many = [stamp(t)] * E.MAX_STAMPS
        self.assertEqual(sum(map(len, E.read_record(record([many[:40], many[40:]], ["sha256"])).chains)), E.MAX_STAMPS)
        missing(record([many[:40], many[40:], [stamp(t)]], ["sha256"]), "too_many", "chain[2]")
        lists = [[bytes([i]) * 32] for i in range(E.MAX_LISTS + 1)]
        most = E.read_record(record([[stamp(t, None, lists[1:])]], ["sha256"]))
        self.assertEqual(len(most.chains[0][0].lists), E.MAX_LISTS)
        missing(record([[stamp(t, None, lists)]], ["sha256"]), "too_many", S0 + ".reducedHashtree")
        with mock.patch.object(O, "DER_ITEMS", 40):
            long = [bytes([i]) * 32 for i in range(41)]
            missing(record([[stamp(t, None, [long])]], ["sha256"]), "too_many", S0 + ".reducedHashtree")


class Build(Base):
    def add(self, der, clock, data, name, at):
        got, imprint = E.next_imprint(der, objects(data), name)
        self.assertEqual(name or got, got)
        return E.append_stamp(der, objects(data), name, clock.token(got, imprint, at))

    def test_a_record_and_its_renewals(self):
        rng = random.Random(6)
        for i in range(60):
            data, clock, at = [b"%d-%d" % (i, k) for k in range(rng.randint(1, 4))], Clock(), NOW - 5000
            data += data[:rng.randint(0, 1)]                                       # the same object twice
            der = self.add(None, clock, data, rng.choice(E.NEW_HASHES), at)
            for _ in range(rng.randint(0, 5)):
                at += 10
                der = self.add(der, clock, data, rng.choice([None, *E.NEW_HASHES]), at)
                got = self.want(der, clock, data=data)
                self.assertEqual((got["remarks"], got["other_hashes"]), ([], 0))
                self.assertEqual(got["time"].gen_time, (NOW - 5000) * 10 ** 6)
            self.assertEqual(self.ask(der, clock, data=[*data, b"no"])["outcome"], "violated")

    def test_against_the_records_built_above(self):
        """the same record, octet for octet, from the two builders"""
        for data in (DATA, DATA[:1]):
            s = Sample(data=data)
            c = Clock()
            t0 = c.token("sha256", root("sha256", [sorted(h("sha256", d) for d in data)]), s.start)
            s0 = stamp(t0, "sha256", [sorted(h("sha256", d) for d in data)] if len(data) > 1 else ())
            t1 = c.token("sha256", h("sha256", t0), s.start + 1)
            s1 = stamp(t1, "sha256")
            again = sorted(renewed("sha512", d, [[s0, s1]]) for d in data)
            t2 = c.token("sha512", root("sha512", [again]), s.start + 2)
            want = record([[s0, s1], [stamp(t2, "sha512", [again] if len(data) > 1 else ())]], ["sha256", "sha512"])
            der = E.append_stamp(None, objects(data), "sha256", t0)
            der = E.append_stamp(der, (), None, t1)                                # the data are not needed
            self.assertEqual(E.append_stamp(der, objects(data), "sha512", t2), want)

    def test_what_a_record_holds_is_kept(self):
        s = Sample()
        head = tlv(0xA0, tlv(0x30, tlv(0x06, b"\x2a\x03") + tlv(0x31, integer(1))))
        der = self.add(record(s.chains, s.names, head=head), s.clock, DATA, None, NOW - 1)
        self.assertEqual(E.read_record(der).head, (alg("sha256") + alg("sha512"), head))
        self.assertEqual(self.ask(der, s.clock)["outcome"], "verified")

    def test_refusals(self):
        s = Sample()
        good = s.clock.token("sha512", E.next_imprint(s.der, (), None)[1], NOW)
        weak = record([[stamp(s.clock.token("sha224", h("sha224", b"a"), 1))]], ["sha224"])
        imprint = tlv(0x30, alg("sha512") + tlv(0x04, E.next_imprint(s.der, (), None)[1]))
        head = [integer(1), tlv(0x06, b"\x2a"), imprint, integer(1)]
        second_60 = tst(b"20261226125960Z", head=head)
        second_60 = second_60[second_60.index(b"\x30\x03\x02\x01\x00") + 5:]
        for args, word in (((None, objects(), None), "needs a hash"), ((None, objects(), "sha1"), "the hash is one of"),
                           ((None, objects(), "sha224"), "the hash is one of"), ((None, (), "sha256"), "the data objects"),
                           ((s.der, (), "sha256"), "the data objects"), ((None, [lambda n: None], "sha256"), "is not known"),
                           ((weak, (), None), "renew the hash")):
            for call in (E.next_imprint, lambda *a: E.append_stamp(*a, good)):
                with self.assertRaisesRegex(ValueError, word):
                    call(*args)
        for token, word in ((s.t2, "something else"), (b"", "not read"), (good + b"\x05\x00", "not read"),
                            (b"\x30\x00", "not read"), (second_60, "not read")):
            with self.assertRaisesRegex(ValueError, word):
                E.append_stamp(s.der, (), None, token)
        with self.assertRaises(E.RecordRefused):
            E.next_imprint(b"", (), None)


class Lists(unittest.TestCase):
    def test_the_hashes(self):
        """one list of hashes in the core: openssl.py's, without the three hashlib does not promise"""
        named = {oid: n.lower().replace("sha-", "sha").replace("sha3-", "sha3_") for oid, (n, _) in O.SIGNER_DIGESTS.items()}
        self.assertEqual({o: n for o, n in named.items() if "/" not in n and n != "sha3_224"}, T.HASHES)
        self.assertLessEqual(set(T.HASHES.values()), hashlib.algorithms_guaranteed)
        for a, b in itertools.combinations((E.VIOLATIONS, E.MISSING, E.REMARKS), 2):
            self.assertEqual(set(a) & set(b) - {"token"}, set())


if __name__ == "__main__":
    unittest.main()
