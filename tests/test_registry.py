# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""README.md, "Algorithms and sources of time" (omega-registry/1): the closed lists, the years, the extension."""
import hashlib
import random
import unittest

import _common  # noqa: F401
from nucleo import registry as R

D = R.DEFAULT
QV = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "Ed25519", "Ed448")
PQ = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87") + tuple(
    "SLH-DSA-%s-%s%s" % (h, n, v) for h in ("SHA2", "SHAKE") for n in ("128", "192", "256") for v in ("s", "f"))
MIXED = ("MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-Ed25519-SHA512",
         "MLDSA87-ECDSA-P384-SHA512")


def refused(test, reason, f, *a, **k):
    with test.assertRaises(R.RegistryRefused) as c:
        f(*a, **k)
    test.assertEqual(c.exception.reason, reason)
    return c.exception


class Lists(unittest.TestCase):
    def test_the_lists_are_these(self):
        self.assertEqual(D.version, "omega-registry/1")
        self.assertEqual(sorted(D.signatures()), sorted(QV + PQ + MIXED))
        self.assertEqual(sorted(D.hashes()), ["sha256", "sha384", "sha3_256", "sha3_384", "sha3_512", "sha512"])
        self.assertEqual(D.time_sources(), {"twine/1.0": "not_before", "nist-beacon/2.0": "not_before",
                                            "drand": "not_before", "rfc3161": "not_after"})
        self.assertEqual({D.family(n) for n in QV}, {"quantum-vulnerable"})
        self.assertEqual({D.family(n) for n in PQ}, {"post-quantum"})
        self.assertEqual({D.family(n) for n in MIXED}, {"composite"})

    def test_the_years_of_nist_ir_8547_table_2(self):
        for name in QV:
            for year, want in ((1970, "acceptable"), (2026, "acceptable"), (2030, "acceptable"), (2031, "deprecated"),
                               (2035, "deprecated"), (2036, "disallowed"), (2046, "disallowed"), (9999, "disallowed")):
                self.assertEqual(D.signature_status(name, year), want, (name, year))
            self.assertEqual(D.allowed_until(name), 2035)
        for name in PQ + MIXED:
            for year in (1970, 2030, 2031, 2036, 2046, 9999):
                self.assertEqual(D.signature_status(name, year), "acceptable", (name, year))
            self.assertIsNone(D.allowed_until(name))

    def test_every_year_has_one_status_and_it_never_gets_better(self):
        order = ["acceptable", "deprecated", "disallowed"]
        for name in D.signatures():
            seen = [order.index(D.signature_status(name, y)) for y in range(1970, 2101)]
            self.assertEqual(seen, sorted(seen), name)

    def test_what_is_outside_is_refused_with_its_reason(self):
        for name in ("rs256", "RS256 ", "HS256", "none", "ES256K", "RS1", "ML-DSA", "SLH-DSA", "", None, 7, b"RS256",
                     ["RS256"], "ML-DSA-65\n", "MLDSA65-RSA3072-PSS-SHA512"):
            refused(self, "unknown_algorithm", D.signature_status, name, 2026)
            refused(self, "unknown_algorithm", D.allowed_until, name)
            refused(self, "unknown_algorithm", D.family, name)
        for year in (1969, 10000, -1, 2026.0, "2026", None, True):
            refused(self, "bad_year", D.signature_status, "RS256", year)
        for name in ("md5", "MD5", "sha1", "SHA1", "SHA-1", "sha_1", "Sha-1", "MD-5"):
            refused(self, "weak_hash", D.hash_function, name)
        for name in ("sha224", "sha3_224", "SHA256", "sha-256", "shake_256", "blake2b", "", None, 5, b"sha256"):
            refused(self, "unknown_hash", D.hash_function, name)
        for kind in ("rfc3161 ", "RFC3161", "twine", "opentimestamps", "", None, 3):
            refused(self, "unknown_time_source", D.time_source_role, kind)

    def test_a_refusal_never_repeats_the_name(self):
        e = refused(self, "unknown_algorithm", D.signature_status, "CANARY-ALG", 2026)
        self.assertNotIn("CANARY", "%s %r" % (e, e))
        e = refused(self, "unknown_hash", D.hash_function, "CANARY-HASH")
        self.assertNotIn("CANARY", "%s %r" % (e, e))

    def test_the_hashes_are_those_of_hashlib(self):
        for name, (lib, size) in D.hashes().items():
            new, n = D.hash_function(name)
            self.assertEqual((new(b"abc").digest(), n), (hashlib.new(lib, b"abc").digest(), size))
            self.assertGreaterEqual(size, 32)

    def test_a_copy_does_not_change_the_registry(self):
        for get in (D.signatures, D.hashes, D.time_sources):
            get().clear()
            self.assertTrue(get())
        D.signatures()["RS256"] = ("post-quantum", None, None)
        self.assertEqual(D.signature_status("RS256", 2036), "disallowed")


class KeySizes(unittest.TestCase):
    """0.8.0: the days of the RSA keys of a path (ECCG ACM v3.0, EU DSS 6.5.2) and of the digests of a token"""

    def test_the_days(self):
        self.assertEqual(R.KEY_SIZES, {"RSA": ((3000, None), (1900, "2029-01-01"), (1024, "2019-10-01")),
                                       "RSA-PSS": ((3000, None), (1900, "2029-01-01"), (1024, "2019-10-01")),
                                       "SHA-224": ((224, "2029-01-01"),), "SHA-512/224": (),
                                       "SHA3-224": (), "SHA-256": ((256, None),),
                                       "SHA-384": ((384, None),), "SHA-512": ((512, None),),
                                       "SHA-512/256": ((256, None),), "SHA3-256": ((256, None),),
                                       "SHA3-384": ((384, None),), "SHA3-512": ((512, None),)})
        for family in ("RSA", "RSA-PSS"):
            for bits, want in ((1023, R.NEVER), (0, R.NEVER), (-1, R.NEVER), (1024, "2019-10-01"), (1899, "2019-10-01"),
                               (1900, "2029-01-01"), (2048, "2029-01-01"), (2999, "2029-01-01"), (3000, None),
                               (2 ** 20, None)):
                self.assertEqual(R.key_size_until(family, bits), want, (family, bits))
        self.assertLess(R.NEVER, "1970-01-01")

    def test_the_days_of_the_digests(self):
        """0.8.0, rule 5: SHA-224 before 2029-01-01 (ETSI TS 119 312 V2.1.1 Table 1, EU DSS 6.5.2), SHA-512/224 and SHA3-224
        on no day"""
        self.assertEqual(R.key_size_until("SHA-224", 224), "2029-01-01")
        self.assertEqual(R.key_size_until("SHA-224", 223), R.NEVER)
        for name in ("SHA-512/224", "SHA3-224"):   # not in Table 1 of TS 119 312, refused by DSS: on no day
            self.assertEqual(R.key_size_until(name, 224), R.NEVER, name)
        for name, bits in (("SHA-256", 256), ("SHA-512/256", 256), ("SHA3-256", 256), ("SHA-384", 384),
                           ("SHA3-384", 384), ("SHA-512", 512), ("SHA3-512", 512)):
            self.assertIsNone(R.key_size_until(name, bits), name)
            self.assertEqual(R.key_size_until(name, bits - 1), R.NEVER, name)

    def test_what_is_outside_is_refused(self):
        for family in ("rsa", "RSA ", "ECDSA", "DSA", "", None, 1):
            refused(self, "unknown_algorithm", R.key_size_until, family, 2048)
        for bits in (2048.0, "2048", None, True):
            with self.assertRaises(TypeError):
                R.key_size_until("RSA", bits)


class Extension(unittest.TestCase):
    def test_a_new_version_adds_and_reads_the_old_one(self):
        e = D.extended("work-registry/2", signatures={"FN-DSA-512": ("post-quantum", None, None),
                                                      "ES256K": ("quantum-vulnerable", 2030, 2035)},
                       time_sources={"opentimestamps": "not_after"}, hashes={"blake2b": ("blake2b", 64)})
        self.assertEqual(e.signature_status("FN-DSA-512", 2046), "acceptable")
        self.assertEqual(e.signature_status("ES256K", 2036), "disallowed")
        self.assertEqual(e.time_source_role("opentimestamps"), "not_after")
        self.assertEqual(e.hash_function("blake2b")[1], 64)
        self.assertEqual(e.signature_status("RS256", 2036), "disallowed")
        self.assertTrue(e.reads("omega-registry/1") and e.reads("work-registry/2"))
        self.assertFalse(D.reads("work-registry/2") or e.reads("work-registry/3") or e.reads(None))
        refused(self, "unknown_algorithm", D.signature_status, "FN-DSA-512", 2046)      # the first one is as it was
        refused(self, "unknown_time_source", D.time_source_role, "opentimestamps")
        e2 = e.extended("work-registry/3")
        self.assertEqual(e2.lineage, ("omega-registry/1", "work-registry/2", "work-registry/3"))

    def test_an_extension_only_adds(self):
        ok = ("post-quantum", None, None)
        for kw in ({"signatures": {"RS256": ok}},                                    # an entry is never changed
                   {"signatures": {"X": ("post-quantum", None)}}, {"signatures": {"X": ["post-quantum", None, None]}},
                   {"signatures": {"X": ("", None, None)}}, {"signatures": {"X": ("f", 2040, 2035)}},
                   {"signatures": {"X": ("f", 2030, None)}}, {"signatures": {"X": ("f", "2030", 2035)}},
                   {"signatures": {"X": ("f", 1, 2)}}, {"signatures": {"": ok}}, {"signatures": {7: ok}},
                   {"hashes": {"sha256": ("sha256", 32)}}, {"hashes": {"md5": ("md5", 16)}},
                   {"hashes": {"SHA-1": ("sha1", 20)}}, {"hashes": {"x": ("sha1", 20)}},
                   {"hashes": {"x": ("md5", 16)}}, {"hashes": {"x": ("sha224", 28)}},
                   {"hashes": {"x": ("sha256", 31)}}, {"hashes": {"x": ("shake_256", 64)}},
                   {"hashes": {"x": ("nothing", 32)}}, {"hashes": {"x": "sha256"}},
                   {"time_sources": {"rfc3161": "not_after"}}, {"time_sources": {"x": "both"}},
                   {"time_sources": {"x": None}}):
            refused(self, "bad_extension", D.extended, "work-registry/2", **kw)
        # the edges of each rule: these are entries, one step further they are not
        e = D.extended("edges/1", signatures={"A": ("f", 1970, 1970), "B": ("f", 9999, 9999), "C": ("f", None, 1970),
                                              "E": ("f", None, 9999)},
                       hashes={"blake2s": ("blake2s", 32)})
        self.assertEqual((e.signature_status("A", 1970), e.signature_status("A", 1971)), ("acceptable", "disallowed"))
        self.assertEqual(e.hash_function("blake2s")[1], 32)
        for entry in (("f", 1969, 2000), ("f", 2000, 10000), ("f", None, 1969), ("f", None, 10000), ("f", 2001, 2000)):
            refused(self, "bad_extension", D.extended, "edges/2", signatures={"X": entry})
        for entry in (["sha256", 32], ("sha256",), (b"sha256", 32), ("sha256", "32"), ("sha256", 32.0),
                      ("sha3_256", 31), ("blake2s", 31), ("sha512", 32), ("sha1", 32), ("md5", 32)):
            refused(self, "bad_extension", D.extended, "edges/2", hashes={"x": entry})
        for name in ("md5", "sha1", "SHA-1", "Md_5"):
            refused(self, "bad_extension", D.extended, "edges/2", hashes={name: ("sha256", 32)})
        for version in ("omega-registry/1", "", None, 2):
            refused(self, "bad_extension", D.extended, version)
        e = D.extended("a/1")
        refused(self, "bad_extension", e.extended, "omega-registry/1")
        refused(self, "bad_extension", e.extended, "a/1")

    def test_generated_names_are_all_refused(self):
        rng = random.Random(8547)
        names = list(D.signatures())
        for _ in range(3000):
            n = rng.choice(names)
            i = rng.randrange(len(n) + 1)
            m = rng.choice((n[:i] + rng.choice("xX-_ 0\n\x00") + n[i:], n[:i] + n[i + 1:], n.lower(), n.upper() + "!",
                            n + n, n[::-1]))
            if m in names:
                continue
            refused(self, "unknown_algorithm", D.signature_status, m, 2026)


if __name__ == "__main__":
    unittest.main()
