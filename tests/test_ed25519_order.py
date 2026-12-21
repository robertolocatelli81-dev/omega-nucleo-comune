# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""nucleo.ed25519_order: keys and R of small order, keys of mixed order, encodings RFC 8032 5.1.3 refuses."""
import importlib.util
import unittest

import _common  # noqa: F401  (the repository root on sys.path)
from nucleo import ed25519_order as eo

# RFC 8032 5.1: the base point B, y = 4/5
B = eo.decode((4 * pow(5, eo.p - 2, eo.p) % eo.p).to_bytes(32, "little"))

# The weak keys omega-evidence refuses by a fixed list (omega_evidence/signing.py WEAK_ED25519_KEYS, main 5db1a91):
# the 8 canonical small-order encodings, and the 2 with the sign bit set on x = 0 (y = 1 and y = p - 1), which RFC 8032
# 5.1.3 does not decode. An oracle written apart from the arithmetic here.
OE_SMALL = [bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")]
OE_NOT_DECODABLE = [bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]


def _torsion():
    """The 8 points of order dividing 8, found from the curve: [L]P for points P until one has order 8."""
    y = 2
    while True:
        P = eo.decode(y.to_bytes(32, "little"))
        y += 1
        if P is None:
            continue
        T = eo.scalar_mul(eo.L, P)
        if not eo.is_neutral(eo.scalar_mul(4, T)):
            pts, Q = [], eo.NEUTRAL
            for _ in range(8):
                pts.append(Q)
                Q = eo.add(Q, T)
            return pts


TORSION = _torsion()
GOOD = eo.encode(eo.scalar_mul(123456789, B))


class Keys(unittest.TestCase):
    def test_good_key_and_base_point(self):
        self.assertIsNone(eo.key_problem(GOOD))
        self.assertIsNone(eo.key_problem(eo.encode(B)))
        self.assertTrue(eo.is_neutral(eo.scalar_mul(eo.L, B)))

    def test_the_8_small_order_points_are_the_list_of_omega_evidence(self):
        found = {eo.encode(T) for T in TORSION}
        self.assertEqual(len(found), 8)
        self.assertEqual(found, set(OE_SMALL))
        for k in OE_SMALL:
            self.assertEqual(eo.key_problem(k), "small_order_key", k.hex())

    def test_sign_bit_on_x_zero_not_decodable(self):
        for k in OE_NOT_DECODABLE:
            self.assertEqual(eo.key_problem(k), "key_not_decodable", k.hex())

    def test_non_canonical_y(self):
        for y in (eo.p, eo.p + 1, eo.p + 18, 2 ** 255 - 1):
            for bit in (0, 1):
                k = (y | (bit << 255)).to_bytes(32, "little") if y < 2 ** 255 else y.to_bytes(32, "little")
                self.assertEqual(eo.key_problem(k), "key_not_decodable", hex(y))

    def test_mixed_order_keys(self):
        A = eo.scalar_mul(987654321, B)
        for T in TORSION[1:]:
            self.assertEqual(eo.key_problem(eo.encode(eo.add(A, T))), "mixed_order_key")
        self.assertIsNone(eo.key_problem(eo.encode(eo.add(A, TORSION[0]))))   # T = neutral: A itself

    def test_decode_gives_back_the_same_point(self):
        """decode then encode is the identity on every decodable key here: a sign of x read the other way gives -P,
        which has the same order and would pass every test above."""
        keys = [GOOD, eo.encode(B)] + OE_SMALL + [eo.encode(eo.scalar_mul(k, B)) for k in range(1, 40)]
        for k in keys:
            self.assertEqual(eo.encode(eo.decode(k)), k, k.hex())

    def test_wrong_lengths_and_types(self):
        for k in (b"", GOOD[:31], GOOD + b"\x00", None, "00" * 32, list(GOOD)):
            self.assertEqual(eo.key_problem(k), "key_not_decodable", repr(k)[:20])

    def test_not_on_curve(self):
        bad = 0
        for y in range(2, 40):
            if eo.decode(y.to_bytes(32, "little")) is None:
                bad += 1
                self.assertEqual(eo.key_problem(y.to_bytes(32, "little")), "key_not_decodable")
        self.assertGreater(bad, 0)   # the loop met points that are not on the curve


class Signatures(unittest.TestCase):
    def test_r(self):
        good_r = eo.encode(eo.scalar_mul(55, B))
        self.assertIsNone(eo.r_problem(good_r + b"\x00" * 32))
        for k in OE_SMALL:
            self.assertEqual(eo.r_problem(k + b"\x00" * 32), "small_order_r")
        for s in (b"", good_r, good_r + b"\x00" * 31, good_r + b"\x00" * 33, None, OE_NOT_DECODABLE[0] + b"\x00" * 32):
            self.assertEqual(eo.r_problem(s), "r_not_decodable", repr(s)[:20])

    def test_strict_problem_key_first_and_cache(self):
        good_sig = eo.encode(eo.scalar_mul(55, B)) + b"\x00" * 32
        small_r = OE_SMALL[0] + b"\x00" * 32
        cache = {}
        self.assertIsNone(eo.strict_problem(GOOD, good_sig, cache))
        self.assertEqual(eo.strict_problem(GOOD, small_r, cache), "small_order_r")
        self.assertEqual(eo.strict_problem(OE_SMALL[4], small_r, cache), "small_order_key")
        self.assertEqual(cache, {GOOD: None, OE_SMALL[4]: "small_order_key"})
        cache[GOOD] = "mixed_order_key"   # the cache is read, not computed again
        self.assertEqual(eo.strict_problem(GOOD, good_sig, cache), "mixed_order_key")

    def test_strict_problem_same_answer_with_and_without_a_cache(self):
        """A key that is not bytes or bytearray: bytes(list(GOOD)) and bytes(memoryview(GOOD)) are GOOD, bytes(32) is
        the all-zero key, bytes(None) and bytes(str) raise. With a cache that knows GOOD the answer was None."""
        good_sig = eo.encode(eo.scalar_mul(55, B)) + b"\x00" * 32
        for k in (list(GOOD), memoryview(GOOD), None, GOOD.hex(), 32, tuple(GOOD)):
            for cache in (None, {}, {GOOD: None, b"\x00" * 32: None}):
                before = None if cache is None else dict(cache)
                self.assertEqual(eo.strict_problem(k, good_sig, cache), "key_not_decodable", repr(k)[:20])
                self.assertEqual(cache, before)   # nothing written under another key's bytes
        cache = {}
        self.assertIsNone(eo.strict_problem(bytearray(GOOD), good_sig, cache))
        self.assertEqual(cache, {GOOD: None})


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography not installed")
class WhyTheRulesExist(unittest.TestCase):
    def test_openssl_accepts_one_signature_for_every_message_under_the_identity_key(self):
        """Positive control: the library alone verifies R = identity, S = 0 under the identity key for any message;
        key_problem refuses that key."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key, sig = OE_SMALL[0], OE_SMALL[0] + b"\x00" * 32
        accepted = 0
        for m in (b"", b"pay 1", b"pay 1000000"):
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(sig, m)
                accepted += 1
            except InvalidSignature:
                pass
        if accepted == 0:
            self.skipTest("this OpenSSL refuses the identity key itself")
        self.assertEqual(accepted, 3)
        self.assertEqual(eo.strict_problem(key, sig), "small_order_key")


class Native(unittest.TestCase):
    """PyNaCl (libsodium) when installed: a key it takes is answered None without the multiplication by L."""

    @staticmethod
    def _cases():
        import hashlib
        good = [eo.encode(eo.scalar_mul(int.from_bytes(hashlib.sha256(b"k%d" % i).digest(), "little") % eo.L, B))
                for i in range(64)]
        mixed = [eo.encode(eo.add(eo.decode(g), T)) for g in good[:8] for T in TORSION[1:]]
        high = [y.to_bytes(32, "little") for y in range(eo.p, 2 ** 255)]
        high += [(y | 1 << 255).to_bytes(32, "little") for y in range(eo.p, 2 ** 255)]
        rand = [hashlib.sha256(b"r%d" % i).digest() for i in range(3000)]
        short = [b"", GOOD[:31], GOOD + b"\0", bytearray(GOOD)]
        return good + [eo.encode(B)] + OE_SMALL + OE_NOT_DECODABLE + mixed + high + rand + short

    def _python_alone(self, k):
        native, eo.NATIVE = eo.NATIVE, None
        try:
            return eo.key_problem(k)
        finally:
            eo.NATIVE = native

    def test_the_native_answers_are_the_python_ones(self):
        import os
        if eo.NATIVE is None:
            if os.environ.get("NUCLEO_REQUIRE_NATIVE") == "1":
                self.fail("NUCLEO_REQUIRE_NATIVE=1 and no usable PyNaCl")
            self.skipTest("PyNaCl not installed")
        seen = set()
        for k in self._cases():
            want = self._python_alone(k)
            seen.add(want)
            self.assertEqual(eo.key_problem(k), want, k.hex())
        self.assertEqual(seen, {None, "key_not_decodable", "small_order_key", "mixed_order_key"})

    def test_a_library_that_answers_otherwise_is_not_used(self):
        self.assertIsNone(eo._native_or_none(None))
        self.assertIsNone(eo._native_or_none(lambda k: True))                        # takes everything
        self.assertIsNone(eo._native_or_none(lambda k: eo.key_problem(k) in (None, "mixed_order_key")))   # takes mixed order
        self.assertIsNone(eo._native_or_none(lambda k: eo.key_problem(k) in (None, "small_order_key")))   # takes small order
        self.assertIsNone(eo._native_or_none(lambda k: int.from_bytes(k, "little") & ((1 << 255) - 1) >= eo.p
                                             or eo.key_problem(k) is None))           # takes y >= p
        no_subgroup = lambda k: eo.decode(k) is not None and not eo.is_neutral(eo.scalar_mul(8, eo.decode(k)))   # noqa: E731
        self.assertIsNone(eo._native_or_none(no_subgroup))                             # no subgroup check
        self.assertIsNone(eo._native_or_none(lambda k: int("x")))                      # raises
        self.assertIsNone(eo._native_or_none(lambda k: False))                         # takes nothing, B neither
        before_1_0_21 = lambda k: (eo.decode(k) is not None and eo.key_problem(k) != "small_order_key"   # noqa: E731
                                   and eo.scalar_mul(eo.L, eo.decode(k))[0] % eo.p == 0)   # libsodium < 1.0.21: X == 0 only
        self.assertIsNone(eo._native_or_none(before_1_0_21))                           # takes B + (0, -1)
        no_small = lambda k: eo.decode(k) is not None and eo.is_neutral(eo.scalar_mul(eo.L, eo.decode(k)))   # noqa: E731
        self.assertIsNone(eo._native_or_none(no_small))                                # takes the neutral point
        honest = lambda k: eo.key_problem(k) is None                                  # noqa: E731
        self.assertIs(eo._native_or_none(honest), honest)
        for T in TORSION:   # a library that takes one more key, of small or mixed order, is not used
            for extra in {eo.encode(T), eo.encode(eo.add(B, T))} - {eo.encode(B)}:
                self.assertIsNone(eo._native_or_none(lambda k, e=extra: k == e or honest(k)), extra.hex())

    def test_a_key_it_takes_does_not_reach_the_multiplication(self):
        if eo.NATIVE is None:
            self.skipTest("PyNaCl not installed")
        native, calls = eo.NATIVE, []
        eo.NATIVE = lambda k: calls.append(k) or native(k)
        try:
            self.assertIsNone(eo.key_problem(GOOD))
            self.assertIsNone(eo.key_problem(bytearray(GOOD)))
            self.assertEqual(eo.key_problem(list(GOOD)), "key_not_decodable")   # not bytes: Python alone, as in 0.7.0
        finally:
            eo.NATIVE = native
        self.assertEqual(calls, [GOOD, GOOD])

    def test_at_import_a_library_that_answers_otherwise_is_not_used(self):
        import sys
        import types
        fake = types.ModuleType("nacl.bindings")
        fake.crypto_core_ed25519_is_valid_point = lambda k: eo.key_problem(k) in (None, "mixed_order_key")
        saved = {n: sys.modules.get(n) for n in ("nacl", "nacl.bindings")}
        sys.modules["nacl"], sys.modules["nacl.bindings"] = types.ModuleType("nacl"), fake
        try:
            spec = importlib.util.spec_from_file_location("eo_copy", eo.__file__)
            copy = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(copy)
        finally:
            for n, m in saved.items():
                if m is None:
                    sys.modules.pop(n, None)
                else:
                    sys.modules[n] = m
        self.assertIsNone(copy.NATIVE)
        self.assertEqual(copy.key_problem(eo.encode(eo.add(eo.decode(GOOD), TORSION[1]))), "mixed_order_key")


if __name__ == "__main__":
    unittest.main()
