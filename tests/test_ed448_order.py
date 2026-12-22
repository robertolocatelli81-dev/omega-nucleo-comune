# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""nucleo.ed448_order (0.9.0): Ed448 keys of small and mixed order, encodings RFC 8032 5.2.3 refuses."""
import hashlib
import importlib.util
import random
import unittest

import _common  # noqa: F401  (the repository root on sys.path)
from nucleo import ed448_order as e

# RFC 8032 5.2: the base point B
B = (int("2245800402959243001876043340998960362467896416325641342461254616869504"
         "15467406032909029192869357953282578032075146446173674602635247710"),
     int("2988192100784814926760179304439306734375440401540802420959282413723315"
         "06189835876003536878655418784733982303233503462500531545062832660"), 1)
# RFC 8032 7.4: the public keys of the test vectors "Blank", "1 octet" (also "1 octet (with context)"), "11 octets",
# "12 octets", "13 octets", "64 octets", "256 octets", "1023 octets"; read from rfc8032.txt on 2026-12-22, each the key
# `cryptography` 50.0.1 derives from the vector's secret key
RFC_KEYS = [bytes.fromhex(h) for h in (
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
    "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
    "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400",
    "3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580",
    "b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb3815c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80",
    "df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00",
    "79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9bfe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00",
    "a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799da08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400")]
# their secret keys, same order: RFC 8032 5.2.5 derives each public key as the encoding of [s]B
RFC_SECRETS = [bytes.fromhex(h) for h in """
6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b
c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e
cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328
258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d939f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b
7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b2949c1bb60700314611732a6c2fea98eebc0266a11a93970100e
d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bff21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01
2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d37569b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5
872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8
""".split()]
SMALL = {"(0, 1)": (1).to_bytes(57, "little"), "(0, -1)": (e.p - 1).to_bytes(57, "little"),
         "(1, 0)": (1 << 455).to_bytes(57, "little"), "(-1, 0)": bytes(57)}


def _torsion():
    """The points of order dividing 4, found from the curve: [L]P for points P until one has order 4."""
    rng = random.Random(7)
    while True:
        P = e.decode(rng.randrange(e.p).to_bytes(57, "little"))
        if P is None:
            continue
        T = e.scalar_mul(e.L, P)
        if not e.is_neutral(e.scalar_mul(2, T)):
            return [e.NEUTRAL, T, e.add(T, T), e.add(e.add(T, T), T)]


class Keys(unittest.TestCase):
    def test_the_base_point_and_the_keys_of_rfc_8032(self):
        self.assertEqual(e.decode(e.encode(B)), B)
        self.assertTrue(e.is_neutral(e.scalar_mul(e.L, B)))
        self.assertFalse(e.is_neutral(e.scalar_mul(4, B)))
        self.assertIsNone(e.key_problem(e.encode(B)))
        for k in RFC_KEYS:
            self.assertIsNone(e.key_problem(k), k.hex())
            self.assertIsNone(e.key_problem(bytearray(k)), k.hex())
        rng = random.Random(1)
        for _ in range(20):
            self.assertIsNone(e.key_problem(e.encode(e.scalar_mul(rng.randrange(1, e.L), B))))

    def test_the_arithmetic_gives_the_keys_of_rfc_8032(self):
        """RFC 8032 5.2.5: s from SHAKE256 of the secret key, pruned; the public key is the encoding of [s]B. Each key
        computed here, encoding included (the sign of x), against the octets of the RFC"""
        for secret, public in zip(RFC_SECRETS, RFC_KEYS):
            h = bytearray(hashlib.shake_256(secret).digest(114)[:57])
            h[0] &= 0xFC
            h[56] = 0
            h[55] |= 0x80
            self.assertEqual(e.encode(e.scalar_mul(int.from_bytes(h, "little"), B)), public, secret.hex())

    def test_the_4_small_order_points_are_found_from_the_curve(self):
        found = {e.encode(T) for T in _torsion()}
        self.assertEqual(found, set(SMALL.values()))
        for name, k in SMALL.items():
            self.assertEqual(e.key_problem(k), "small_order_key", name)

    def test_mixed_order_keys(self):
        A = e.scalar_mul(987654321, B)
        T = _torsion()
        for t in T[1:]:
            self.assertEqual(e.key_problem(e.encode(e.add(A, t))), "mixed_order_key")
        self.assertIsNone(e.key_problem(e.encode(e.add(A, T[0]))))   # the neutral point: A itself
        for k in RFC_KEYS:
            self.assertEqual(e.key_problem(e.encode(e.add(e.decode(k), T[1]))), "mixed_order_key", k.hex())

    def test_encodings_rfc_8032_refuses(self):
        for y in (e.p, e.p + 1, e.p + 2, 2 ** 448 - 1, 2 ** 448, 2 ** 455 - 1):
            for bit in (0, 1):
                self.assertEqual(e.key_problem((y | bit << 455).to_bytes(57, "little")), "key_not_decodable", hex(y))
        for y in (1, e.p - 1):   # x = 0 with the sign bit set
            self.assertEqual(e.key_problem((y | 1 << 455).to_bytes(57, "little")), "key_not_decodable")
        for k in RFC_KEYS:       # the same key, a bit of 448 to 454 set
            for bit in range(448, 455):
                self.assertEqual(e.key_problem((int.from_bytes(k, "little") | 1 << bit).to_bytes(57, "little")),
                                 "key_not_decodable")

    def test_decode_and_the_curve(self):
        rng = random.Random(3)
        on = off = 0
        for _ in range(400):
            enc = (rng.randrange(e.p) | rng.randrange(2) << 455).to_bytes(57, "little")
            P = e.decode(enc)
            n = int.from_bytes(enc, "little")
            y = n & ((1 << 455) - 1)
            if P is None:
                off += 1
                if y < e.p:   # an x exists only when (y^2 - 1)/(d y^2 - 1) is a square
                    u, v = (y * y - 1) % e.p, (e.d * y * y - 1) % e.p
                    self.assertNotEqual(pow(u * pow(v, e.p - 2, e.p) % e.p, (e.p - 1) // 2, e.p), 1)
                continue
            on += 1
            x = P[0]
            self.assertEqual((x * x + y * y) % e.p, (1 + e.d * x * x * y * y) % e.p)
            self.assertEqual(e.encode(P), enc)
        self.assertGreater(on, 50)
        self.assertGreater(off, 50)

    def test_wrong_lengths_and_types(self):
        good = RFC_KEYS[0]
        for k in (b"", good[:56], good + b"\x00", None, good.hex(), list(good), memoryview(good), 57):
            self.assertEqual(e.key_problem(k), "key_not_decodable", repr(k)[:20])


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography not installed")
class WhyTheRuleExists(unittest.TestCase):
    def test_openssl_takes_one_signature_for_every_message_under_a_key_of_order_4(self):
        """R = (1, 0), S = 0 under the key (1, 0): measured with OpenSSL 3.0.22 and cryptography 50.0.1 on 2026-12-22"""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey, Ed448PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        k = SMALL["(1, 0)"]
        took = 0
        for m in (b"a", b"b", b"any message"):
            try:
                Ed448PublicKey.from_public_bytes(k).verify(k + bytes(57), m)
                took += 1
            except (InvalidSignature, ValueError):
                pass
        if not took:
            self.skipTest("this OpenSSL refuses the signature under the key of order 4")
        self.assertEqual(took, 3)
        self.assertEqual(e.key_problem(k), "small_order_key")
        for _ in range(20):   # the keys the library makes are taken
            pub = Ed448PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self.assertIsNone(e.key_problem(pub))


if __name__ == "__main__":
    unittest.main()
