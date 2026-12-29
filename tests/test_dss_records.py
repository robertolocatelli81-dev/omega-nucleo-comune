# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""The 28 evidence records in DER that EU DSS (the European Commission"s signature library) keeps as test files, read by
nucleo/evidence_record.py: made by other products, none by us.

The files are EU DSS"s, under LGPL-2.1 (its LICENSE, read on 2026-12-29): they are not in this repository. `python
tests/test_dss_records.py fetch FOLDER` downloads them from the commit below, each with its SHA-256, and the tests run when
NUCLEO_DSS names that folder. The data each record covers is in the tests of DSS at the same commit.

No list of trusted authorities is used: each record is read once without anchors, and once with, as anchors, the
certificates of its own time-stamps, a minute after the last one. That second reading is NO trust (anyone can sign a token
under a root of his own): it is here to run the check of a path on tokens made by others."""
import base64
import hashlib
import os
import sys
import unittest
import urllib.request

import _common  # noqa: F401
from nucleo import evidence_record as E
from nucleo import openssl as O
from nucleo import rfc3161 as T

COMMIT = "83af6c8bab2ea6882ed4901d5cdcb6893b53c8f7"   # of 2026-12-21
URL = "https://raw.githubusercontent.com/esig/dss/%s/dss-evidence-record-asn1/src/test/resources/%s"
FOLDER = os.environ.get("NUCLEO_DSS")
SHA256 = {
    "1_0_Initial.er": "ffa0fe29fcb302dca6db8653f5822e1b89d6b05aefc579d5da267cd8716308a1",
    "1_1_Renew_Unsorted.er": "5d49f744979f076cac438f488b30019c394a8996403037e4e5e276d504a9c6a0",
    "1_2_Renew_Unsorted.er": "c4bab5ea5a4c31a20d23cdad1795c2b2d4b164a9a94b009cf66bd01bde8a7eb4",
    "1_3_Renew_Unsorted.er": "bf119ea1c97ccc24e99b2041901f2fe13a858d059b1a0afbf0cec35b8cc4e481",
    "BIN-1.bin": "a1d4e7b50d9693f9a31b2e9484ea6adfa585837730fe2ba94d13a5d4c81c32df",
    "BIN-1_ER.ers": "7b639924fbd4a19a6b1c3ff823ecbaed2b6e5263207761ef7907bb8f7550d0a5",
    "BIN-1_ER_malformed.ers": "33a07b5f55b96d7c89ac11e7abe76279f6f8261b48b8935f57d294403cd0ec73",
    "BIN-2_ER.ers": "e60c9e2adb6a02c6179803a37ff86997229732846390d1f308683b55ee244156",
    "BIN-3_ER.ers": "b9f833cc6e56c0684261fe96e1a0348531524b93f36a7a08309ffe86da85e27b",
    "BIN-4_ER.ers": "b9f833cc6e56c0684261fe96e1a0348531524b93f36a7a08309ffe86da85e27b",
    "ER-2Chains3ATS.ers": "48e404487ee37c0a265eb197d2f697c5ff73d5863a084fdbb9f0dfbeeee0bd34",
    "ER-2Chains3ATS1.bin": "eecc4d3352c0e965fd88795edfd1a60c5ac09b3c1100c052ebb6ae0bd3432b26",
    "ER-2Chains3ATS2.bin": "9ce2d7d350f9418407439f0ca11dcc12ab9f7cdb15f9ecc5eca935482602b872",
    "LKSG_4.ers": "f8a11b75fb80735c2edc8a8b11057d22e3e2ab342eb3a6a58fc2cb258aff738b",
    "bsi_gov_vte-lza_002.bin": "00fc1da7ef4e6b3e88a5474be182dce871b677d4f00eec45ce536fc2246b153f",
    "bsi_gov_vte-lza_002.ers": "c7435822447be0f6db17653692b8f78a0141f9f617b7b34156601cb8b526b43e",
    "d-trust.tsr": "1f9f5b92b9df5678cd57a7b47feeadde365017bd67e5e7468a5adf14f6cc901f",
    "er-asn1-chain-renewal-duplicated-data-invalid.ers": "d0705b7c0e207bf059d424eb4a551edc55144934e6273c96f7b53501613b3b04",
    "er-asn1-chain-renewal-invalid.ers": "c0d864a387f20ba690ec31985fa5cdfc8289946887972cf859d1a96ee64f797e",
    "er-asn1-full-renewal-duplicated-data.ers": "5dfaab046c240f6e630644af25a7b89012b3aa1e8542bfdfc5a6320702307219",
    "er-asn1-full-renewal-five-ats-chain.ers": "9b6d3d2439d3e8ca0efa1a5ea34c678c44f160f4c05cc0bc13cea726a1ac3fda",
    "er-asn1-full-renewal-three-ats-chain.ers": "a6c9c04c028ca10043eec9a2beabeeb5e18e08265e68eefa9dc1272f9fc079ae",
    "er-asn1-full-renewal-tst-renewal-chain-renewal.ers": "d6b9e27c1153c24fe9d3fa9e0965167065e3e197e6df608f9deeff781ef27389",
    "er-asn1-full-renewal-tst-renewal.ers": "f1137877614fff4e6b64047ae516bf652e8ed6cc7ea495a463c2f9d0e84410fb",
    "er-asn1-full-renewal-two-ats-chain.ers": "7ebed6ec5ad944bc19d29fa7cbdb7c9991769ee01fcd21495c2c623da6d2122c",
    "er-asn1-full-renewal.ers": "b283fad8cff71f53c7597c160f89b6cfae727d38c1caf931d3e87f7081fc6055",
    "er-asn1-on-tst.ers": "934abe570dd74b532201faa5204557a0fdb7ffbfbc6cd6a4ddf9108eb7bec1ae",
    "er-asn1-one-level-hashtree.ers": "25948e505612f0ffce18e6a0787d5f2b9c9707e56282865a21622f469d740459",
    "er-asn1-simple-invalid.ers": "0d322520f0212ecb07a349275648a83f76558a48b4ee7fce92d40011df606c58",
    "er-asn1-simple.ers": "1af64e0193a3620cc3a1fe74ce77be39be89d7a498c46417d79034a31472a187",
    "er-asn1-tst-renewal-invalid.ers": "0b1102ae8055eef9ddc2b6f78817e8183340353ab734912945af251eb36b3a1a",
    "er-asn1-tst-renewal.ers": "d37de16229e4ddf01ac57fe3bf2d173ab1df4c936a3a6429350b0fa7465222ee",
    "evidencerecord.ers": "43102965d722ab4170e574f6f1cc6faf85371675dabea5e26d8de7aef1398a61",
}
GROUP = [("sha256", "EPRF0uQcTYjnF+PyR1a52z9fXpKZEAUx3d+jQAFfPos="),
         ("sha256", "go+iO1ByVKxsnCPfTfTkZ9WYK45d52Dc7mrV1lUl6Ho="),
         ("sha256", "kG60U/JtBW9QHmxPX2+FH+I3q6FvtwS0G0kE1j6BT4Q="),
         ("sha256", "Oida+g+rN0DmsVgqZOgAex7lYghgYcgQth4CXl5idH0="),
         ("sha256", "ZAiUg2B6CyVNPSiMgeaR4utRLwD3PPvMMBwXt0r3L7E="),
         ("sha256", "zFMwgPw86LH0Py/DPEAqMA3uqMgatCJe0UwKJxifjD8=")]
PAIR = ["ER-2Chains3ATS1.bin", "ER-2Chains3ATS2.bin"]
LKSG = ("sha256", "SMP/0kaannOThgfDF1Dly2qUG2Zbj5YMyNLSRZHWkO0=",
        "sha384", "EfWPNqRRVrdEffJtLzF/l13oPz9qGQ5IR/sbRZxglqIzS95wy128Yi/KBEGKaIIX")
# record: (its data, a file or the bytes or a digest; the outcome of the second reading; the reasons that give it)
RECORDS = {
    "1_0_Initial.er": ([b"123456"], "verified", ""),
    "1_1_Renew_Unsorted.er": ([b"123456"], "verified", ""),
    "1_2_Renew_Unsorted.er": ([b"123456"], "verified", ""),
    "1_3_Renew_Unsorted.er": ([b"123456"], "verified", ""),
    "BIN-1_ER.ers": (["BIN-1.bin"], "verified", ""),
    "BIN-2_ER.ers": (["BIN-1.bin"], "verified", ""),
    "BIN-3_ER.ers": (["BIN-1.bin"], "verified", ""),
    "BIN-4_ER.ers": (["BIN-1.bin"], "verified", ""),
    "BIN-1_ER_malformed.ers": (["BIN-1.bin"], "violated", "shape"),
    "ER-2Chains3ATS.ers": (PAIR, "verified", ""),
    "LKSG_4.ers": ([LKSG], "not_established", "token"),
    "bsi_gov_vte-lza_002.ers": (["bsi_gov_vte-lza_002.bin"], "violated", "object"),
    "er-asn1-chain-renewal-duplicated-data-invalid.ers": ([b"\t"], "violated", "hash_tree_renewal"),
    "er-asn1-chain-renewal-invalid.ers": ([b"\t"], "violated", "hash_tree_renewal"),
    "er-asn1-full-renewal-duplicated-data.ers": ([b"\t"], "verified", ""),
    "er-asn1-full-renewal.ers": ([b"\x03"], "verified", ""),
    "er-asn1-full-renewal-two-ats-chain.ers": ([b"\x03"], "not_established", "token"),
    "er-asn1-full-renewal-three-ats-chain.ers": ([b"\x03"], "not_established", "token"),
    "er-asn1-full-renewal-five-ats-chain.ers": ([b"\x03"], "not_established", "token"),
    "er-asn1-full-renewal-tst-renewal.ers": ([b"\x03"], "not_established", "token"),
    "er-asn1-full-renewal-tst-renewal-chain-renewal.ers": ([b"\x03"], "not_established", "token"),
    "er-asn1-on-tst.ers": (["d-trust.tsr"], "not_established", "token"),
    "er-asn1-one-level-hashtree.ers": ([b"\x02"], "verified", ""),
    "er-asn1-simple.ers": ([b"1"], "verified", ""),
    "er-asn1-simple-invalid.ers": ([b"1"], "violated", "object root"),
    "er-asn1-tst-renewal.ers": (PAIR, "verified", ""),
    "er-asn1-tst-renewal-invalid.ers": (PAIR, "violated", "root time_stamp_renewal"),
    "evidencerecord.ers": (GROUP, "verified", ""),
}


def read(name):
    with open(os.path.join(FOLDER, name), "rb") as f:
        return f.read()


def digests(one):
    if type(one) is tuple:
        known = dict(zip(one[::2], one[1::2]))
        return lambda name: base64.b64decode(known[name]) if name in known else None
    return E.digest_of_bytes(one if type(one) is bytes else read(one))


def own_anchors(record):
    """the certificates inside the record: for these tests alone, never an anchor of a work"""
    return b"".join(T._pem(c) for chain in record.chains for s in chain for c in T._read(s.token).certificates)


@unittest.skipUnless(FOLDER, "NUCLEO_DSS names no folder with the files of EU DSS")
class Records(unittest.TestCase):
    def ask(self, der, data, anchors, now):
        check = T.token_check(anchors, env=dict(os.environ), timeout=60)
        return E.verify_record(der, [digests(d) for d in data], check, now)

    def test_the_files(self):
        self.assertEqual(len(RECORDS), 28)
        for name, want in SHA256.items():
            self.assertEqual(hashlib.sha256(read(name)).hexdigest(), want, name)

    def test_each_record(self):
        for name, (data, outcome, why) in RECORDS.items():
            with self.subTest(name):
                der = read(name)
                try:
                    record = E.read_record(der)
                except E.RecordRefused as e:
                    self.assertEqual((outcome, why), ("violated", e.reason))
                    continue
                now = record.chains[-1][-1].time.gen_time // 10 ** 6 + 60
                got = self.ask(der, data, own_anchors(record), now)
                reasons = {r[0] for r in got["violations"] or got["missing"]}
                self.assertEqual((got["outcome"], sorted(reasons)), (outcome, why.split()), got)
                # without an anchor: what is violated stays so, and no signature is found false
                blind = self.ask(der, data, None, now)
                self.assertEqual(blind["outcome"], "violated" if outcome == "violated" else "not_established")
                self.assertEqual(blind["violations"], got["violations"])
                if outcome == "verified":   # the control: other data, and an octet of the last token
                    self.assertEqual(self.ask(der, [b"other data"], None, now)["outcome"], "violated")
                    bad = der[:-1] + bytes([der[-1] ^ 1])
                    self.assertNotEqual(self.ask(bad, data, own_anchors(record), now)["outcome"], "verified")

    def test_rule_10_on_each_time_stamp(self):
        """the numbers of README.md, "A check by openssl", rule 10: none of these tokens is refused by it"""
        stamps, tokens = 0, {}
        for name, (_, _, why) in RECORDS.items():
            if why != "shape":
                for chain in E.read_record(read(name)).chains:
                    for s in chain:
                        stamps, tokens[s.token] = stamps + 1, s.time.gen_time // 10 ** 6
        qc, written, named, carried, taken = 0, 0, 0, 0, 0
        for token, at in tokens.items():
            parts = T._read(token)
            extensions = [O._inside(e, 0x30) for f in parts.tst[5:] if f[0] == 0xA1 for e in O._inside(f, 0xA1)]
            self.assertEqual({O._oid(e[0][1]) for e in extensions} - {"1.3.6.1.5.5.7.1.3"}, set())
            qc, written = qc + bool(extensions), written + any(e[1:-1] == [(0x01, b"\0")] for e in extensions)
            ids = max((ids for _, ids in T._essids(parts)), key=len)
            named += len(ids) > 1
            carried += len(ids) > 1 and all(any(T._names(i, kind, c) for c in parts.certificates)
                                            for kind, ids in T._essids(parts) for i in ids)
            self.assertIsNone(T._form_problem(token, parts))
            anchors = b"".join(map(T._pem, parts.certificates))   # its own: see own_anchors
            got = T.token_check(anchors, env=dict(os.environ), timeout=60)(
                token, T.HASHES[O.token_imprint(T.reply_of(token))[0]], O.token_imprint(T.reply_of(token))[1], at + 1)
            self.assertNotIn(got[1], ("not_read", "signer_attributes"))
            taken += len(ids) > 1 and got[0] == "verified"
        self.assertEqual((stamps, len(tokens), qc, written, named, carried, taken), (73, 31, 17, 7, 11, 11, 4))

    def test_the_line_ends_of_the_bsi_record(self):
        """the file of its data was committed to DSS with LF line ends; the record covers it with CR LF"""
        der = read("bsi_gov_vte-lza_002.ers")
        record = E.read_record(der)
        data = read("bsi_gov_vte-lza_002.bin").replace(b"\n", b"\r\n")
        got = self.ask(der, [data], own_anchors(record), record.chains[-1][-1].time.gen_time // 10 ** 6 + 60)
        self.assertEqual((got["outcome"], got["other_hashes"]), ("verified", 2))


def fetch(folder):
    os.makedirs(folder, exist_ok=True)
    for name, want in SHA256.items():
        with urllib.request.urlopen(URL % (COMMIT, name), timeout=60) as r:   # noqa: S310 (an https URL written above)
            data = r.read(1 << 20)
        if hashlib.sha256(data).hexdigest() != want:
            sys.exit("%s: not the file of the commit" % name)
        with open(os.path.join(folder, name), "wb") as f:
            f.write(data)
    print("%d files" % len(SHA256))


if __name__ == "__main__":
    if sys.argv[1:2] == ["fetch"] and len(sys.argv) == 3:
        fetch(sys.argv[2])
    else:
        unittest.main()
