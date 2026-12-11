# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""The module is not the algorithm; without cryptography the answer is None."""
import sys
import types
import unittest
from unittest import mock

import _common  # noqa: F401
from nucleo import mldsa as M


class Unsupported(Exception):
    pass


def library(key):
    """a cryptography with the module mldsa, whose MLDSA65PrivateKey.from_seed_bytes is `key`"""
    cls = type("MLDSA65PrivateKey", (), {"from_seed_bytes": staticmethod(key)})
    mods = {n: types.ModuleType(n) for n in ("cryptography", "cryptography.exceptions", "cryptography.hazmat",
                                             "cryptography.hazmat.primitives", "cryptography.hazmat.primitives.asymmetric")}
    mods["cryptography.exceptions"].UnsupportedAlgorithm = Unsupported
    mods["cryptography.hazmat.primitives.asymmetric"].mldsa = types.SimpleNamespace(MLDSA65PrivateKey=cls)
    return mock.patch.dict(sys.modules, mods), cls


class MlDsa(unittest.TestCase):
    def test_absent(self):
        with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.exceptions": None}):
            self.assertIsNone(M.mldsa_private_class())

    def test_the_module_without_the_algorithm(self):
        def refuse(seed):
            raise Unsupported("ML-DSA-65 is not supported by this backend.")
        with library(refuse)[0]:
            self.assertIsNone(M.mldsa_private_class())

    def test_the_algorithm(self):
        seeds = []
        patch, cls = library(seeds.append)
        with patch:
            self.assertIs(M.mldsa_private_class(), cls)
            self.assertEqual(seeds, [bytes(32)])
            self.assertIsNone(M.mldsa_private_class(87))            # a library without this one

    def test_another_error_is_not_hidden(self):
        def broken(seed):
            raise ValueError("x")
        with library(broken)[0], self.assertRaises(ValueError):
            M.mldsa_private_class()

    def test_closed_levels(self):
        for bad in (0, 2, 66, "65", "65PublicKey", None):
            with self.assertRaises(ValueError):
                M.mldsa_private_class(bad)


if __name__ == "__main__":
    unittest.main()
