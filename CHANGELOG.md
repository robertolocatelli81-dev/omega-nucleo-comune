# Changelog

## 0.11.2 (2027-01-01)

- `nucleo/arguments.py`, new: the rule "A private key on the command line" of README.md. `private_keys(argv, public=())` gives
  the arguments with the form of a private key, `repeats(text, keys)` says whether a text repeats one, `KeyParser` is argparse
  with both. Tests: `tests/test_arguments.py`. The works that copy the core take it one by one: a copy alone changes nothing.
- `openssl.token_read_whole(reply, folder, run)`, new: whether openssl reads a token with every certificate it came with, also
  those that `token_with_admitted_certificates` takes out. Test: `test_rule_6_a_token_openssl_reads_whole`.

## 0.11.1 (2026-12-31)

- `json_loads_strict` refuses a number with a digit that is not 0-9. The json of Python without its C module, up to
  Python 3.11 (PyPy 3.10 is one), takes a digit of any script, and `{"a": 1６}` was read there as 16; with the C module it
  was already refused. The reason is `not_json`, or `trailing_data` when the digit comes after a number that is the whole
  text: `1６` alone is `trailing_data` with the C module and `not_json` without it. Test: `DigitsOfOtherScripts` in `tests/test_jsonio_strict.py`,
  which puts that reader back.
- `json_loads_strict` refuses an escape `\u` that four of 0-9, A-F, a-f do not follow (`not_json`). The same reader took the
  four characters with `int(x, 16)`: `"\u+041"`, `"\u 041"`, `"\u0_41"` and `"\u００４１"` were `"A"` there, and
  `"\u-041"` was a bare `ValueError`, against "nothing else is raised" of the rule; with the C module, and from Python 3.12
  without it, they were already `not_json`. Tests: `EscapesWithoutFourHexDigits`, which puts that reader back, and
  `WithoutTheCModule`, which runs both classes in a process where `_json` is taken away.
- Measured on CPython 3.9 and 3.11 with `_json` taken away, on 150 000 texts made from eight JSON texts by random changes:
  the same texts are read, with the same values, as with the C module (0.11.0: 3 080 differ; the first commit of 0.11.1,
  64c43d8: 1 783, all with `\u`). On PyPy 3.10 (7.3.19) the same: none of the 150 000 differs.
  The reason of a refusal is not always the same on the two readers: 1 680 of those texts are refused by both with two
  reasons (`trailing_data` and `not_json` for 1 674 of them), as 278 were on 0.11.0.

## 0.11.0 (2026-12-30)

- `nucleo/evidence_record.py`, new: the rule "Evidence records" of README.md. `verify_record` answers `verified`,
  `violated` or `not_established` for an EvidenceRecord of RFC 4998 in DER and the data it is of; `next_imprint` and
  `append_stamp` make one and renew it (Timestamp Renewal and Hash-Tree Renewal). Tests: `tests/test_evidence_record.py`,
  on records built there a second time from the text of the RFC (150 of random shape; every octet, every element and 1500
  pairs of elements of one of them changed), and `tests/test_dss_records.py`, on the 28 records of EU DSS.
- `nucleo/rfc3161.py`, new: rule 9 of "A check by openssl". `ts -verify` of OpenSSL 3.0.22 fails on good tokens signed with
  RSASSA-PSS, with an OCSP response among their revocation data, or whose signer is named by subjectKeyIdentifier;
  `token_check` checks them, and says apart what is proven false and what is not established. Tests:
  `tests/test_rfc3161.py`, against `ts -verify` where it reads the token.
- After review, before any tag (9a77fd5 was the commit reviewed): the certificates signingCertificate names after the
  signer's are checked to be of the path (`_essids`, `_names`, `MAX_NAMED`; `test_the_certificates_named_after_the_signers`);
  genTime is read with `openssl.token_time`, and a critical extension of the TSTInfo, or one that is not of the form of
  an Extension, is `not_read` (`test_the_time_and_the_extensions_of_a_token`, `test_an_extension_of_a_token`), and so is
  a policy, a serialNumber, an ordering, a nonce or the identifier of an extension that is not DER: `cms -verify` does
  not read the TSTInfo, and `ts -verify` refuses them (`test_the_members_of_the_tstinfo_nothing_else_reads`); without a
  path, a weak key that is of no path is `path` and not `key`
  (`test_keys_and_digests`, the rows after `k1`); `read_record` looks at the version before the shape (`test_shapes`).
- The function `token_check` gives answers `not_read` for a hash name that is not in `OIDS` (`sha1`); it raised KeyError
  (`test_what_is_proven_false`). No record reaches it with such a name.
- `rfc3161.token_problem(token, signer, anchors, others, stands)`, new: rule 10 of "A check by openssl", the part of
  `token_check` for a work with its own check of the signature and the path (`test_token_problem`: each of three faults, and
  every two and three of them). With it `token_check` changes in two points, both before any tag: a token that names more
  than its signer has to name every issuer that is no anchor (`test_the_names_limit_the_path`; `ts -verify` does not ask
  it), and one that names its chain passes also when a second certificate of a named intermediate is given
  (`test_a_named_certificate_with_a_twin`; it was `signer_attributes`).
- `rfc3161.token_of(reply)` and `openssl.token_imprint(reply)`, new. Inside `openssl.py`, a bound of rule 8 is now told apart from bytes that are not
  DER; the functions there answer as before.
- `SOURCES.json` pins the folder of the records of EU DSS and the status of RFC 5035.
- `fonti.py`: an answer cut before its Content-Length is `Unreachable`; its SHA-256 was told as that of a source that
  changed (`test_an_answer_shorter_than_its_content_length_is_unreachable`).
- CI: macOS on Intel alone, 15 with Python 3.9 and 26 with 3.14; no longer on Apple chips: the author runs 3.9 to 3.14 on
  a Mac with one before a release. No limit any more on the jobs that run at once: it held back Linux and Windows too.

## 0.10.0 (2026-12-26)

- `nucleo/openssl.py`, `rsa_key_problem(n, e, at=)`: rule 6 of "A check by openssl" in README.md for an RSA key that is
  not in a certificate (a JWK, a PEM public key). The rule was reached only through the DER of a certificate, and a work
  that verifies RS256 under a JWK had no way to refuse a key whose modulus is a prime, under which anyone computes the
  private exponent. The same code, reasons and messages as `path_key_problem` (`_rsa_key`, now called by both); n or e not an
  int, or a bool: `TypeError`; negative: `not_read`. Test: `test_an_rsa_key_alone` (each modulus and exponent of the
  table on five days, against the answer for a certificate of the same key).
- The message of a `weak_key` for an RSA exponent outside 2^16 < e < 2^256 names it: "its key is not admitted (its RSA
  exponent is not over 2^16 and under 2^256; RSA of 3000 bits ...)". Three RSA-2048 roots of Debian ca-certificates
  20250419 have e = 3, 3 and 43147, and the message listed the sizes alone. The reason stays `weak_key`, and the lists
  of `admitted_certificates` and `token_with_admitted_certificates` are unchanged: works run a second check on that word
  alone. On that file 0.9.1 and 0.10.0 give the same reasons on 2026-12-26 and 2029-01-01, and three messages differ.
  Test: `test_the_reason_names_the_exponent`.
- `token_time(reply)`, `TokenTime`, `TokenTimeRefused`, `TIME_REASONS`: rule 7 of "A check by openssl", new. genTime and
  accuracy of a RFC 3161 token (section 2.4.2) and the interval between them, in whole microseconds; an accuracy not
  stated is None, never 0; a form that is not DER, or millis or micros outside 1 to 999, is refused; so is a reply
  that does not begin with a PKIStatusInfo. Compared on 2026-12-26 with `openssl ts -reply -text` (OpenSSL 3.0.22) on
  the files named `*.tsr` or `*.tst` under the home folder and the temporary folder of this machine, most of them made
  by tests (a set that moves while tests run: 1316 distinct when copied): 1271 read by both, each with the same time
  and accuracy (935 state no accuracy); 44 read by neither; one, a reply whose status is a rejection and that holds a
  token, is refused by openssl for its status and read here, as the rule says. Tests: `tests/test_token_time.py`.
- Security, rule 8 of "A check by openssl", new: `DER_ITEMS` = 65536 elements at one level and `OID_OCTETS` = 128 octets
  of an object identifier are read, no more. `weak_token_signature` runs before any signature is checked, and on 0.9.1
  a token of 16 MiB filled with elements of 2 octets took a peak of 595 MiB, and an identifier of one arc a time growing
  with the square of its length (2.8 s at 128 KiB); now 84 MiB and under 0.01 s. Verdicts change only for such bytes: they
  are not read (`not_read` for a key whose algorithm identifier is over 128 octets, `weak_key` before). Test:
  `test_what_a_reader_keeps_is_bounded`.
- `fonti.py` reads the answer of a source with `json_loads_bounded` (512 levels on every Python) in place of `json.loads`.
- `SOURCES.json` pins the status of RFC 3161 and RFC 5816 (rfc-editor.org, read on 2026-12-26).

## 0.9.1 (2026-12-25)

- Security, rule 6 of "A check by openssl" in README.md: the point check of an Ed25519 or Ed448 key, added in 0.9.0,
  is pure Python (1.4 ms an Ed25519 key, 9.3 ms an Ed448 key, Python 3.11) and took nothing of `RSA_WORK`. The
  certificates of a token are under no signature, so anyone adds some: measured on 2026-12-25,
  `token_with_admitted_certificates` took 10.3 s for 1000 copies of one Ed448 certificate (a token of 268 KiB) and
  48.4 s for 4000, the time growing with the size of the token (found by an automated security review of a work that
  copies 0.9.0). Now each Ed25519 key takes 1 and each Ed448 key 4 of the same work (`EDDSA_WORK`, a unit of
  `RSA_WORK` being about 2.8 ms by the measure of 0.9.0): at most 1024 Ed25519 or 256 Ed448 keys in one token, 8192 or
  2048 in one call of `path_key_problem` or `admitted_certificates`; the next key is `not_read`. The same two tokens
  take 3.2 and 3.1 s. Verdicts change only for a token or a file whose RSA and EdDSA keys together take more than the
  work of the call, where until 0.9.0 the RSA keys alone counted: of two RSA keys of 8192 bits and one Ed25519 key in
  one token, the third is now `not_read`.
- Security, rule 4: `admitted_certificates` and `anchors_above` looked for the END of a block once for each BEGIN line
  that no END follows, to the end of the file: 2.2 s for a file of 4000 such lines (109 KiB), 35 s for 16000
  (438 KiB; measured on 2026-12-25, Python 3.11). Such a file is now answered at once, with the same answer (no
  certificate, `not a file of certificates alone`); every other file is read as before. Test:
  `test_begin_lines_without_end`.
- Security, `nucleo/bell_beacon.py`: a chain record carries its RSA key, and `verify_strand` verifies the signature
  before it compares the pin; the size of the key had no bound, and the time grows faster than it: 1.8 s for a record
  of 342 KiB (n of 1 048 576 bits), 27 s for one of 1.3 MiB (measured on 2026-12-25, Python 3.11). A key of more than
  8192 bits is now `key` (`MAX_RSA_BITS`). No work calls this module today. Test: `test_key_n`.
- Tests: `test_eddsa_work` (each bound and the key after it, a token of both, the point check never called over the
  bound, keys the check refuses, RSA and EdDSA keys in one token); it fails on 0.9.0. In
  `test_rsa_sign_cache_and_work` the certificate that takes no work is ML-DSA-65, no longer Ed25519.

## 0.9.0 (2026-12-22)

- Security, rule 6 of "A check by openssl" in README.md: an Ed25519 or Ed448 key of a path must be a point of the
  subgroup of order L. Up to 0.8.0 `path_key_problem`, `admitted_certificates` and `token_with_admitted_certificates`
  judged an EdDSA key by its algorithm and length alone. Under the Ed25519 key 01||0^31 the signature 01||0^63 (R the
  neutral point, S = 0) verifies on every message, and under the Ed448 key (1, 0), of order 4, R = (1, 0), S = 0 does
  (RFC 8032 5.1.7 and 5.2.7 allow the cofactored equation). Measured on 2026-12-22 with OpenSSL 3.0.22 and
  `cryptography` 50.0.1: a root whose key is set to such a point and a leaf "signed" so by one without the root's key
  pass `openssl verify` at `-auth_level 1` and `2` and `verify_directly_issued_by`; a CRL "signed" so passes
  `is_signature_valid`; cryptovalid-opencore 0.32.0 answered `verified` for an RFC 3161 token on such a chain, and read
  such a CRL as the root's (found by the NEMESIS review of 2026-12-22). Now:
  - a key of 32 (Ed25519) or 57 (Ed448) octets that RFC 8032 does not decode, of small order or of mixed order is the
    new reason `eddsa_point`; a key of another length stays `weak_key`
    (`KEY_REASONS` is `("weak_key", "not_read", "eddsa_point", "rsa_key")`), message "its Ed25519 key is refused (<the reason of
    key_problem>)" or the same for Ed448. Not `weak_key`: no proof of existence keeps it. It holds on every day, for
    every certificate of the path (the root or anchor included) and for the certificate of the issuer of a CRL, which a
    work passes to `path_key_problem`.
  - The second run (rule 6): a work that filters with `admitted_certificates` and `token_with_admitted_certificates`
    runs the check again with `LOOSE` only when every reason left out is `weak_key`; any other reason (`not_read`,
    `eddsa_point`, `rsa_key`, and one a later version adds) is the answer. Up to 0.8.0 the second run followed every
    refusal: openssl takes the forged paths, and the answer would have been `weak_key`, a key a proof of existence keeps;
    and openssl reads certificates this reader does not (the forged Ed25519 root with its outer length not in the
    shortest form passes `openssl verify` and is `not_read` here).
  - `nucleo/ed448_order.py`, new (rule "Ed448 keys"): `key_problem(pub)`, written from RFC 8032 5.2; no work of the
    author had an Ed448 check. Ed25519 keys go through `ed25519_order.key_problem` (of 0.7.0, as 0.8.0 left it).
  - Not added: a check of R in the signature of a certificate. Under a key of the subgroup one without the private key does not make an R of small order verify: OpenSSL 3.0.22
    and `cryptography` 50.0.1 took none of the 8 of Ed25519 and the 4 of Ed448 with S = 0, S = 1 and a random S (72
    checks). The holder of the key does, with S = k*s (R the neutral point for Ed25519, R = (1, 0) or (-1, 0) for
    Ed448: taken by both, measured on 2026-12-22), and signs what it wants anyway; that signature gives its secret
    scalar to every reader (s = S/k mod L).
  - an RSA key (`rsaEncryption`, `id-RSASSA-PSS`) of a path is the new reason `rsa_key` when it fails the plausibility
    tests of NIST SP 800-89 (November 2006, in force; PDF sha256 5fe82a3a…3810) section 5.3.3, tests 3 to 5 (n and e
    odd, n composite and not a power, no factor of n under 752), when e = 1, or when n has more than 8192 bits
    (`RSA_MAX_BITS`: the test of compositeness takes one modular exponentiation, 1.3 to 1.5 s at 8192 bits, 0.074 to 0.081 s at 3072), on every day
    and before its parameters and size are judged; message "its RSA key is refused (<why>)" (or RSA-PSS). Up to 0.8.0
    such a key was admitted at an admitted size (else, and for e = 1 or an even e, `weak_key`). Measured on 2026-12-22
    with OpenSSL 3.0.22 and `cryptography` 50.0.1: a root whose modulus is a prime (of 3072 bits made by `openssl
    prime`, or 2^3217 - 1), the square of a prime of 1536 bits or 3 times a prime, or whose e is 1, and a leaf signed
    with the private exponent anyone computes from it, pass `openssl verify` at `-auth_level` 1, 2 and 3, and but for
    e = 1 `verify_directly_issued_by`; with 2 times a prime both refuse the leaf. Compositeness is
    Miller-Rabin (FIPS 186-5 B.3.1) with the base 2: every prime is refused; a strong pseudoprime to the base 2 is
    refused too. The decimal r printed in SP 800-89 5.3.3 is the product of the odd primes from 3 to 743 (131), not to
    751 as its text says (751 does not divide it): the 132 primes under 752 are used. Rule 6 in README.md gives the
    sources (SP 800-89, FIPS 186-5, SP 800-56B Rev. 2 6.4.2.2) and how each test is made. The odd exponent of rule 6
    (TS 119 312 6.2.2.1) is now this test: an even e is `rsa_key`, no longer `weak_key`. The tests are plausibility
    tests: SP 800-89 says an adversary can construct a key that passes them. A root whose modulus is 757 or 1009 times a
    prime, a prime of 64 bits times a prime, or two primes of 1536 bits less than 1000 apart passes them, and a leaf
    signed with the exponent computed from the factors passes `openssl verify` at levels 1, 2 and 3 (measured on
    2026-12-22): not judged here.
  - Review of d221463 (2026-12-22). An INTEGER of an RSA key written without its leading zero octet is read without a
    sign, as openssl reads it, and the tests come first: a root with a prime modulus written so passed `openssl verify`
    and was `weak_key`, it is `rsa_key`. The answers are kept by modulus, of 8192 bits at most: kept by (n, e), 40 moduli
    of 4 MB each stayed in memory (171 MB), and so did 40 exponents. `RSA_WORK` = 8192: one call of `path_key_problem`
    or `admitted_certificates` tests RSA keys up to it, a key counting the cube of its bits over 1024, rounded up (16
    keys of 8192 bits, 128 of 4096, 1024 of 2048); `token_with_admitted_certificates` an eighth; the RSA key after that
    is `not_read`. Without it 200 certificates with different keys of 8192 bits, in tokens of 50, 50 and 100, took
    288 s (Python 3.11); the 200 in one token take 2.6 s with it. The file of the 148 roots of Debian ca-certificates
    20250419 counts 4488 and takes 12.8 s the first time in a process.
  - `nucleo_sync.py` copies twelve modules (`ed448_order.py` added to `MODULES`).
  - `SOURCES.json` pins the PDFs of NIST SP 800-89 and FIPS 186-5 (sha256 of 2026-12-22): the weekly check says when
    they move.
  Tests: `PathKeys.test_eddsa_keys_off_the_subgroup` (25 refused keys: 14 of Ed25519, 11 of Ed448; points of small order,
  three of Ed25519 and the four of Ed448, keys of mixed order, encodings RFC 8032 refuses; each with and without a version field, on three days, at each
  of three places of a path, in a file of certificates and in a token; an Ed25519, an Ed448 and an ML-DSA key admitted as the control);
  `Chains.test_rule_6_refuses_an_eddsa_anchor_anyone_signs_under` (certificates made by openssl, Ed25519 and Ed448: the
  real chain passes, an altered signature and the forged signature under the real key are refused by openssl, the
  forged root is `eddsa_point`, and `not_read` with its outer length not in the shortest form; whether openssl alone
  takes each forged chain is written in the log); `PathKeys.WEAK` has four raw keys one octet longer than their size;
  `PathKeys.test_rsa_keys_anyone_signs_under` (23 refused keys: primes, powers, small factors, even moduli, e = 1, even
  e, over 8192 bits; each as `rsaEncryption` and `id-RSASSA-PSS`, with and without parameters and a version field, on
  three days, at each of three places of a path, in a file of certificates and in a token; the bounds on their
  admitted side: 757 times, 8192 bits, e = 2^16 + 1); `PathKeys.test_rsa_sign_cache_and_work` (INTEGERs without their zero octet; what is kept; the bound of work on
  its two sides for keys of 1024 to 8192 bits, in a path, a file and a token; on d221463 it fails);
  `PathKeys.test_rsa_moduli_generated` (every odd n within 20000 of
  757^2 against trial division; random primes of 256, 512 and 1024 bits from a Miller-Rabin of the test file with 24
  random bases, their products, powers and multiples by 3, 5, 743, 751 and 757; the product of the 132 primes);
  `Chains.test_rule_6_refuses_an_rsa_anchor_anyone_signs_under` (keys of 2048, 3072 and 4096 bits made by openssl are
  admitted; a root of 3072 bits made by openssl, its key put to the moduli and the e above, a leaf signed with the
  computed exponent: `rsa_key`; whether openssl alone takes each is written in the log); the RSA moduli of
  `PathKeys.GOOD` and `WEAK` are now 757 times a number without a factor under 757 (they were 2^(bits - 1) + 1, which
  for 2048 bits is a multiple of 3); "RSA e even" and "RSA e = 2^16" moved from `WEAK` to the refused keys; the Ed25519 and
  Ed448 keys of `PathKeys.GOOD` are now points of the subgroup (they were 0x01 repeated, which is not);
  tests/test_ed448_order.py (8: the base point and the eight public keys of the nine test vectors of RFC 8032 7.4 (two
  share a key), computed from their secret keys; the four points of small order found from the curve; keys of mixed order; encodings refused;
  decoding against the curve equation; wrong lengths and types; with `cryptography`, OpenSSL takes R = (1, 0), S = 0 on
  three messages under the key (1, 0), and 20 keys it makes are taken); tests/test_secrets.py counts the new module.
  On 0.8.0 (10fe509) `test_eddsa_keys_off_the_subgroup` and `test_rule_6_refuses_an_eddsa_anchor_anyone_signs_under`
  fail (the 25 keys are admitted there: `path_key_problem` answers None).
  Mechanical mutants (an operator, a number, a string, `and`/`or`, `not`, `is`, None, each in turn) of the changed code
  lines of nucleo/openssl.py (17) and of every code line of nucleo/ed448_order.py (159): 176 of 176 fail a test, 10 of
  them by running past 30 s (a test that does not end). Earlier runs left seven alive that changed no answer (a None
  read only as false, a floor division equal on p = 3 mod 4, a leading zero bit, a reduction of numbers already
  reduced): those lines are written now so that no such mutant exists. A second set (a condition put to true or false,
  a name for another of its line, other operators, a statement taken away; 2026-12-22) left alive in nucleo/openssl.py
  one that a test did not see, a raw key longer than its size read as admitted (`!=` as `<`): the four keys of
  `PathKeys.WEAK` above fail it now. The RSA rule, the same mechanical set on its new lines of nucleo/openssl.py
  (2026-12-22): 181 mutants, 162 fail a test; the 19 alive change no answer: 4 give the same list of primes (the test
  compares the whole list), 2 let 752 under the bound (even: not in the list), 2 the size of the cache, 4 add squarings to
  Miller-Rabin (a^(2^j (n - 1)) = -1 mod n has no odd solution n), 4 try more exponents c or start Newton's steps higher,
  3 are on values an earlier test has already refused (e = 2^16, e = 2^256, a second parameter). Two rewritten after
  the first run: the guard `n < 757 * 757` (a prime under it went to Miller-Rabin with the same answer) is `n == 1`, and
  the tests have Fermat pseudoprimes to 2 that Miller-Rabin finds composite and strong pseudoprimes to 2 not to 3.
  After the review of d221463 (2026-12-22, another mechanical set on the lines of the RSA rule as they are now, the
  bound of work and the sign included; `PathKeys` and the RSA test of `Chains`): 275 mutants, 254 fail a test; the 21
  alive change no answer: 4 give the same list of primes, 2 let 752 under the bound, 4 add squarings to Miller-Rabin,
  4 try more exponents c or start Newton's steps higher, 2 are on e = 2^16 and e = 2^256 (even: refused before), 5 put
  the index -1 for 0 in a list of one element. Seven of them (the four on Miller-Rabin, `// 8` for `// 9`, `continue`
  for `break`, Newton's start doubled) gave the answers of the code on every odd n under 300000 and on 1458 larger
  numbers, where two mutants known to differ did. `tests/timed.py` (new) runs unittest with a time for each test, and
  the CI's steps "Tests" (300 s a test, 10 minutes the step) and "The chains on OpenSSL 3" (120 s, 6 minutes) use it:
  the job on macos-26-intel with Python 3.14 was stopped twice by the 20 minutes of the job (run 51069293383; once in
  each of the two steps, which take 239 s and, on 0.8.0, 49 s there) and left no log; the cause is not known. Here
  the whole suite takes 136 s on Python 3.14.8 and its slowest test 32 s; a test of 30 s under a time of 2 s stops
  the run with exit 1 and the place it was in (Python 3.9 and 3.14).

## 0.8.0 (2026-12-21)

- Security, rule 6 of "A check by openssl" in README.md: every key of a path is admitted. Since 0.3.0 (commit 3018830,
  2026-12-11) `CHAIN` was `-auth_level 1`, which took a path with an RSA key of 1024 bits (the signer's, an
  intermediate's or the anchor's), and openssl takes one on secp256k1 (128 bits of security) at every level that takes P-256 (up to 3; levels 4
  and 5 refuse both). Measured on
  2026-12-21 with OpenSSL 3.0.22 on eight chains of a census of the works. Now:
  - `CHAIN` is `-auth_level 2 -propquery ""`: RSA under 2048 bits on the path openssl builds is refused. `LOOSE`
    (`-auth_level 1`) serves the check of certificates rule 6 has judged, and its second run.
  - `path_key_problem(certs, at=)`: None, or `(reason, message)` for the first certificate (DER) whose key is not
    admitted on the day `at` ("YYYY-MM-DD": the day of the check, or of a proof of existence); `reason` is `weak_key`
    (ETSI EN 319 102-1 V1.4.1, 5.2.8.4.1: INDETERMINATE, CRYPTO_CONSTRAINTS_FAILURE_NO_POE) or `not_read`. After ECCG
    Agreed Cryptographic Mechanisms v3.0 (December 2026), which Implementing Regulations (EU) 2025/1929 (TIS-7.6.2-05A)
    and 2025/1942 (VPR-B-16) name: on every day RSA (rsaEncryption, RSASSA-PSS) of 3000 bits or more, ECDSA on P-256,
    P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, Ed25519, Ed448, ML-DSA-44/65/87 and pure SLH-DSA
    of 192 and 256 bits; RSA of 1900 to 2999 bits before 2029-01-01 (an RSA key of 2048 bits up to 2028-12-31); RSA of
    1024 to 1899 bits before 2019-10-01; every RSA exponent odd, 2^16 < e < 2^256; anything else on no day. FRP256v1,
    agreed, is refused: OpenSSL 3.0.22 and `cryptography` 50.0.1 do not read it. The key is read from the DER with the
    reader of rule 5: no dependency, no clock.
  - `nucleo/registry.py`: `KEY_SIZES` and `key_size_until(family, bits)`, the days of the RSA sizes (and, below, of the digests of rule 5). Compared with EU
    DSS 6.5.2 (`constraint.xml`): the same days from 1024 to 2999 bits; no end for 3000 bits or more (DSS: 2035-01-01
    when the signature is made with the padding of PKCS #1 v1.5, never with RSASSA-PSS; ETSI TS 119 312 V2.1.1 has
    PKCS #1 v1.5 "L" to 31.12.2034: a day of the algorithm of a signature, which this version does not read); nothing under 1024 bits; secp256k1 and the curves not agreed refused; EdDSA, ML-DSA and SLH-DSA taken.
  - `admitted_certificates(pem, at=)` and `token_with_admitted_certificates(reply, at=)`: the certificates of a file,
    and of a token, whose key is admitted on `at`, and the reasons of the others. The work gives openssl only those,
    so the path it builds is made of admitted keys; a weak certificate off the path, in the token or among the anchors,
    changes nothing, and a weak twin of a certificate of the path (its name, another key) is not chosen.
  - Tests: `PathKeys` (7: 35 admitted keys, 40 refused as `weak_key` and 15 as `not_read`, each with and without a
    version field; the days of RSA and a malformed `at`; certificates not read; the index on the path; PEM files; the
    certificates of a token, unchanged byte for byte when nothing is left out; DER lengths written); in `Chains` (OpenSSL 3):
    `test_level_2_refuses_rsa_of_1024_bits` (with level 1 as the control), `test_rule_6_on_the_path_openssl_builds` (14
    chains and a weak twin, checked with `LOOSE` on what was kept: RSA-2048, EC P-256/P-384, brainpool pass, and an
    intermediate of RSA-1904 that `CHAIN` refuses; secp256k1 or RSA-1024 as signer, intermediate or anchor refused,
    CHAIN alone taking secp256k1 as the control; RSA-1024 kept with a proof of existence of 2019-09-30 and taken under
    `LOOSE`, not under `CHAIN`; weak certificates off the path pass; a broken chain fails, also with
    weak certificates present, and the second run with `LOOSE` then fails too),
    `test_rule_6_reads_the_keys_openssl_writes`, and in `test_md5_and_sha1` `LOOSE` refuses MD5 and SHA-1;
    tests/test_registry.py `KeySizes` (2). Every new test fails on c055d0f. Mechanical mutants of the new lines of
    nucleo/openssl.py and nucleo/registry.py (519, docstrings left out; the lines changed after them run again, 115):
    all fail a test but 15 that change no answer: four `return None` written into themselves; two bounds of e that
    are even where e must be odd; the text of an error (2); a bound of `at` written as "1970-0-01" or "1970-01-0",
    where `at` has two digits there and a month or day 00 is refused by the calendar (2); `NEVER` written as another
    text before "1970-01-01", where every `at` is from 1970 (5).
- Security, rule 5 of "A check by openssl": the digests of 224 bits of a token's signature have a day.
  `weak_token_signature(reply, at=)` takes the day `at` ("YYYY-MM-DD", the day of the check or of a proof of
  existence), by name and required, as `path_key_problem`: a call without it (0.5.0 to 0.7.0) is a TypeError, so each
  work that copies 0.8.0 passes it. SHA-224 is admitted before 2029-01-01 and a reason from
  that day ("... made over SHA-224 (SignerInfo digestAlgorithm), admitted before 2029-01-01"); SHA-512/224 and SHA3-224
  are a reason on every day ("... admitted on no day"); up to 0.7.0 the three were admitted on every day. The other seven digests of `SIGNER_DIGESTS` have no day. `SIGNER_DIGESTS` is now a dict,
  identifier -> (name, bits), with the same ten identifiers; the days are in `registry.KEY_SIZES`, with those of RSA.
  Sources: ETSI TS 119 312 V2.1.1 (2026-06), Table 1 (SHA-224 L[2028]) and clause 7.3, Table 4 (sha224-with-rsa L[2028]); EU
  DSS 6.5.2 `constraint.xml` (SHA224, 2029-01-01; after its `UpdateDate` 2026-11-01 DSS's default policy only warns
  from that day, `LevelAfterUpdate="WARN"`: here the day is a reason). Not the year 2025 of ECCG "Deprecated ACM mechanisms" v1.0, nor the
  "< 2026-01-01" of the informative Annex D of TS 119 312: README.md says why. SHA-512/224 and SHA3-224 are not in Table 1 of TS 119
  312, whose list "shall be used" (clause 5.1), and DSS's default policy refuses them: here too, on every day.
  Tests: `TokenSignature.test_the_digests_of_224_bits_have_a_day` (SHA-224 on 1970-01-01, 2026-12-21, 2028-12-31
  taken, on 2029-01-01, 2029-01-02, 9999-12-31 refused; SHA-512/224 and SHA3-224 refused on 1970-01-01,
  2026-12-21, 2028-12-31 and 9999-12-31; the seven others taken on every day, SHA-256 the control; a
  weak digest and a dated one in two SignerInfos, in both orders), `test_the_day_is_a_day`, the exact
  `SIGNER_DIGESTS` in `test_the_list_of_digests_is_closed`, `KeySizes.test_the_days_of_the_digests`; on ddeb7c1 eight
  of the nine tests of `TokenSignature` fail (`at` is not taken there; `test_der_lengths_in_their_shortest_form_only`
  passes) and the three digests gave None. Mechanical
  mutants of the new lines of nucleo/openssl.py and nucleo/registry.py, counted before SHA-512/224 and SHA3-224 were
  refused on every day (130): all fail a test but 33, 32 in comments and docstrings and one that changes no answer
  (`return None or (...)`); the three mechanical mutants of the code lines of that change all fail a test.
- `nucleo/ed25519_order.py`: with PyNaCl installed, `key_problem` answers None without the multiplication by L for a
  key that libsodium's `crypto_core_ed25519_is_valid_point` takes (canonical, on the curve, not of small order, in the
  subgroup of order L); any other key is answered by the Python code, so the reason stays the one of 0.7.0. At import
  that function must answer as `key_problem` on 17 keys (the base point taken; the 8 points of order dividing 8, the
  base point plus each of the 7 not neutral and an encoding with y >= p refused), else it is not used (`NATIVE` is
  None): libsodium before 1.0.21 (PyNaCl up to 1.6.1, and PyNaCl built on such a system libsodium) takes B + (0, -1),
  a key of mixed order (libsodium commit ad3004ec87, 2025-12-29), and is not used. Measured on 2026-12-21, one machine: 2000 keys in
  2.80 s, 0.164 s with PyNaCl 1.6.2; the answers equal on the 3173 inputs of the test (every class, and three of a wrong length). Nothing needs PyNaCl.
  Tests: `Native`, four (`NUCLEO_REQUIRE_NATIVE=1` turns the skip without PyNaCl into a failure). CI: a step with
  PyNaCl 1.6.2 (`NUCLEO_REQUIRE_NATIVE=1`) on every system, and one on Linux with PyNaCl 1.5.0, where `NATIVE` is None.

## 0.7.0 — 2026-12-20

- `nucleo/ed25519_order.py`, rule "Ed25519 keys and R" in README.md: `key_problem`, `r_problem`, `strict_problem`.
  The code of pq-scitt's `ed25519_order.py` (cryptovalid-opencore 0.21.0) with one change: `strict_problem` answers
  `key_not_decodable` for a key that is not bytes or bytearray before it reads the cache (there, with a cache, None or
  a str raised TypeError, and a list or a memoryview of a known good key was answered None). Until now five works kept their
  own check (two with this code, three with a fixed table that does not see keys of mixed order) and rigorous-levels'
  prototype wrote a sixth; from this version a work copies this one by nucleo_sync.py. Tests:
  tests/test_ed25519_order.py, 12 (the eight points of small order found from the curve equal omega-evidence's table;
  keys of mixed order; encodings RFC 8032 5.1.3 refuses; decode then encode gives back the key; R; the cache; the
  same answer with and without a cache for a key that is not bytes; a positive control: OpenSSL through `cryptography`
  verifies R = identity, S = 0 under the identity key for three messages). 30 mutants of the module, each run with
  `python3 -B` (no stale bytecode): 29 fail a test; the one left (`is_neutral` without its test of X) is equivalent:
  on the curve y = 1 gives x = 0.
- `nucleo/files.py`: `read_regular(path, limit)` and `ReadRefused`, rule "Reading a file a caller names": from
  rigorous-levels' prototype of 2026-12-19; a file whose size or modification time differs after the read, or that
  gave fewer bytes than its size, is refused too, not only one that grows. The bytes are read twice and a file whose
  two readings differ is refused: a rewrite in place that keeps the size within one tick of the file system's clock
  moves neither size nor time (measured on Linux, btrfs, a thread that rewrites 4 MiB in place for 4 s: without the
  second reading every run returned mixed reads (17 to 131 in three runs), none with it); two readings that agree are
  not a lock. `limit` is an int >= 0, checked before the open (NaN refused no size; -2 read the whole file); O_NOCTTY
  (a terminal named by the path became the controlling terminal of a session leader); a folder whose open the system
  itself refuses (Windows) is `ReadRefused` too. Tests: tests/test_read_regular.py, 18 (a FIFO without a writer in a
  thread with a deadline, a device, a folder, the limit, a limit of 2**62, grown, shortened, rewritten, fewer and more
  bytes than the size, the descriptor closed; the limit's type and sign, ReadRefused a ValueError, the bytes asked of
  read() and the file closed, shortened to exactly the limit, a terminal, a folder whose open the system refuses, two
  readings that differ). 32 mutants of the function: 32 fail a test; without O_NONBLOCK the FIFO test fails.
- `nucleo_sync.py`: `MODULES` has `ed25519_order.py`.
- tests/test_secrets.py: the census has `ed25519_order.py` (no file, no child, no clock) and says that `read_regular`
  opens the path its caller gives; tests/test_secrets.py and tests/test_nucleo_sync.py close the files they read (11 and
  1 ResourceWarning under `python3 -X dev` on 0.6.0, none now).

## 0.6.0 — 2026-12-20

- `nucleo/files.py`: `create_private` and `private_tmpdir` on Windows raise OSError, as `_set_dacl` promises, when
  whoami.exe does not answer within its 60 s (subprocess.TimeoutExpired, not an OSError, came out until now); the file
  or folder is still removed. Test: tests/test_files.py, `WhoamiThatDoesNotAnswer` (both tests fail on a68f3d2).
- `nucleo_sync.py`: `_put` closes the descriptor when `os.fdopen` raises, before removing the temporary file (on
  Windows a file still open cannot be removed). Test: tests/test_nucleo_sync.py, `PutClosesItsDescriptor`.
- `tools/check_programs.py`, run by the CI: a program started by its name in the forms ruff S607 does not see (a name
  held in a constant, the first word of a command string, a `shutil.which` whose answer is not checked to be
  absolute); ruff S607 itself is no longer ignored outside tests/ (ruff.toml). A work runs the tool from a clone of
  this repository on its own code. Test: tests/test_check_programs.py.

- `nucleo/bell_beacon.py`: `verify_strand`, `verify_tixel`, `verify_run`, `not_before`, `parse_cid`, `dag_cbor`,
  `from_dag_json`, `BeaconRefused`, `REASONS`, `HASHES`, `CURBY_CHAINS`; rule "A Twine beacon" in README.md. Standard
  library only (RSA verified with `pow`). Measured on 2026-12-18 on records of https://random.colorado.edu/api: the
  chain records of CURBy-Q, CURBy-RNG and NIST-bell-experiment and 9 pulses (CURBy-Q 84644-84647 as a run, 84000,
  70000, 40000; the last pulse of CURBy-RNG and of NIST-bell-experiment) pass; the same RSA signature of pulse 84646
  checked by `openssl dgst -sha256 -verify` (OpenSSL 3.0.22): Verified OK, and Verification failure with one bit of it
  changed. Eight changes of those records refused (a byte of the timestamp; the same with the CID made again; the
  signature; a pulse left out; two swapped; another chain pinned; a pulse of another chain; a key field added).
- Tests: tests/test_bell_beacon.py (28 tests; records made and signed in the test with a key made in the test; every
  change of a closed level made again with its CID and signature; up to 1 200 generated changes and cuts of the text;
  RealRecords with NUCLEO_TWINE_VECTORS); tests/test_secrets.py, the census: bell_beacon opens no file, starts no
  program, reads no environment variable, imports no network module. Mechanical mutants of every added line of
  `nucleo/bell_beacon.py` (2026-12-19, a closed list of mechanical changes): 261, of which 253 fail a test. The 8
  others change no answer: six shown by the code read and by 60 000 generated inputs each with the answer of the
  original (a mutant that does change answers, seen by the same bench, gave 3 054 differences in 20 000): the range
  checks of an integer in `dag_cbor` and `_head` (`_head` refuses the same integers), the step of a varint (a value
  of two bytes or more is refused in every field either way), the length limit of a CID text (no CID that long is
  valid); two are returns whose value no caller uses.
- Review of 2026-12-19, before the tag: `not_before` with `pinned=None` answered for any chain signed by any key; it
  is now `not_pinned`. `verify_run` refuses a `texts` that is not a list or a tuple (`wrong_type`; a TypeError came
  out). A chain with `links_radix` 1 is refused, as twine-rs (`chain.rs`) refuses it. `nucleo/longterm.py` finds the
  year of a time by arithmetic: `time.gmtime` of Windows raises OSError after 3000-12-31 (Microsoft, `_gmtime64_s`),
  and `verify_renewal` takes times up to 9999-12-31; equal to `time.gmtime` on the first and the last second of every
  day from 1970 to 9999 (5 865 794 times, Linux). `tools/check_programs.py` also follows `import subprocess as sp`,
  `from subprocess import run`, the same for `os`, `os.posix_spawnp` and an f-string that begins with the name; it
  skips the files `test_*.py`, as its docstring says, not every name that begins with "test". Tests:
  tests/test_bell_beacon.py `test_not_before_needs_its_pin`, `test_a_run_is_a_list`, `OneTextForEachValue`;
  tests/test_longterm.py `Years`; tests/test_check_programs.py `test_the_names_an_import_gives`;
  tests/test_files.py `test_each_call_a_new_name`; tests/test_secrets.py: `JsonLoadsStrict` takes the text and the
  cases of `JsonLoadsBounded` and no longer runs its three tests a second time.

- `nucleo/registry.py`: `DEFAULT` (`omega-registry/1`), `Registry` (`signature_status`, `allowed_until`, `family`,
  `hash_function`, `long_term_hash`, `time_source_role`, `reads`, `extended`), `RegistryRefused`; rule "Algorithms and
  sources of time" in README.md. The years are those of NIST IR 8547 (final, October 2026), Table 2; an extension adds
  entries under a new version name and never changes one.
- `nucleo/longterm.py`: `time_window`, `verify_renewal`, `next_imprint`, `append_link`, `digest_of_bytes`,
  `RenewalRefused`; rule "A window of time and its renewal" in README.md, format `omega-renewal/1`, after RFC 4998
  sections 5.2 and 5.3 (not its ASN.1). Standard library only; no clock, file, program or network. Measured on
  2026-12-18 with RFC 3161 tokens made and verified by OpenSSL 3.0.22: two links hold in 2035 and are `expired` in
  2036 (the tokens are RSA).
- `nucleo/bell_beacon.py`: `not_before` also returns `signature_algorithm` (`RS256`) and `time_source` (`twine/1.0`),
  names of the registry; `CURBY_STOPPED`, the chains without new pulses on 2026-12-18.
- `SOURCES.json`: the last pulse of CURBy-Q (sha256 of the answer), NIST IR 8547, the status of RFC 4998 and of
  RFC 10073.
- Tests: tests/test_registry.py, tests/test_longterm.py; the census of tests/test_secrets.py names the two modules
  (no file, program, environment variable, network module or clock).

## 0.5.0 — 2026-12-17

- Security, `nucleo/openssl.py`: `weak_token_signature(reply)`, `SIGNER_DIGESTS` and `WEAK_DIGESTS`, rule 5 of "A check
  by openssl" in README.md. `CHAIN` (`-auth_level 1 -propquery ""`) looks at the certificates of the chain, not at the
  token's own signature: a token of `openssl ts -reply` with `signer_digest = sha1`, under a chain of SHA-256
  certificates, passes `openssl ts -verify` with `CHAIN` (exit 0, measured with OpenSSL 3.0.22 on 2026-12-17).
  `weak_token_signature` reads every SignerInfo of the token (RFC 5652 §5.3) as DER and names a digestAlgorithm that
  is not SHA-2 or SHA-3 (`SIGNER_DIGESTS`, a closed list of ten identifiers): MD2, MD4, MD5 and SHA-1 by name, anything
  else by its identifier, because openssl reads sha1WithRSAEncryption written there as SHA-1 and md5WithRSAEncryption
  as MD5 and verifies the token (measured with OpenSSL 3.0.22 on 2026-12-17). It also names a SignerInfo it cannot
  read (BER, a cut reply, a length not in its shortest form); a reply without a token is left to its status. The same
  check was written in omega-evidence (0.16.0, in preparation) and omega-cra-evol (0.15.0, in preparation) on
  2026-12-17.
- Tests: tests/test_openssl.py, `TokenSignature` (the four weak identifiers and SHA-256 in both forms of `sid`, the ten
  identifiers of the closed list and seven outside it, a weak SignerInfo before and after a good one, 24 replies not
  read, the shortest form of a DER length and of an object identifier, a rejection without a token) and a real token
  of `openssl ts -reply` signed over SHA-1 and over SHA-256, and the SHA-1 one with sha1WithRSAEncryption written as
  its digest. Where openssl does not sign a token over SHA-1 when `signer_digest = sha1` asks for it (OpenSSL 4.1.0 on
  the Windows runners and the openssl of the macOS runners, CI of 2026-12-17) the test writes SHA-1 as the name of the
  digest of the token it got and asserts the same refusals, without the two controls by openssl (`cms -verify` and
  `ts -verify` of the alias); in the step of the chains on the Linux runners of the CI that case is a failure
  (`NUCLEO_REQUIRE_SHA1_TOKEN`).
  38 mutants of the new lines: 37 fail a test; one (a length of more than four bytes is refused) changes
  no answer on a reply shorter than 4 GiB.

## 0.4.0 — 2026-12-13

- `nucleo/isolation.py`: `run_isolation_test`, `play`, `chsh_statistic`, `binomial_tail`, `IsolationResult` (two
  verdicts: `leak` on the rounds won, `signalling` on the marginals), `IsolationRefused` (`reason`, one of the 6 of
  `REASONS`). Rule "Isolation by CHSH" in README.md. Tests: tests/test_isolation.py (the 16 local strategies at
  S <= 2, a channel with flat marginals at S = 4, a channel used in half the rounds, an answer that copies the other's
  bit, false positives of adaptive parties with memory under alpha, a file channel between real processes, a second
  answer in a round, the children of a party stopped with it (process group on POSIX, job object on Windows),
  the refusals of each of the 6 reasons).
- `nucleo_sync.py` copies `isolation.py` too: a copy holds eight modules. A copy made with 0.3.0 is `stale` for
  `nucleo_sync.py check` of 0.4.0, as at every version, and is named so (`stale_version:0.3.0!=0.4.0`). Up to 0.3.0 a
  copy of a version with another list of modules was named by its manifest instead (`manifest_missing_file:mldsa.py`
  for a copy of 0.2.0 checked by 0.3.0, measured on 2026-12-13), with the same exit status 1. `copy` renews it.
- CI: the one curl download (gitleaks) retries (5 times, 15 s apart); on Linux two tests of isolation run behind a real
  `bwrap`, where a skip is a failure.

## 0.3.0 — 2026-12-12

- `fonti.py check SOURCES.json` (format `omega-sources/1`, README "Sources that move"): where the sources a work has
  pinned (a release, a commit of a path, an IETF draft's revision and state, a PyPI version, the SHA-256 of a file)
  stand today; exit 1 when one moved. Closed: a file outside the format is refused before any request. It changes
  nothing. Each work runs it every week. A tool beside `nucleo_sync.py`, not a module copied into the works.
- Self-updating: `.github/dependabot.yml` (Actions, the ruff pin), the CI also runs every week, and the sources in
  `SOURCES.json` are checked every Monday (`.github/workflows/sources-drift.yml`).
- `nucleo/openssl.py`: `run_openssl`, `NotRun` (`reason`, one of the 6 of `NOT_RUN`), `crashed`, `CHAIN`,
  `anchors_above`. Rule "A check by openssl" in README.md. It was written in ap2-evidence-pack 1.11.3, omega-evidence 0.15.1
  and agent-payment-chain 0.21.12, in preparation on 2026-12-11, each with its copy; the copies differed: with an openssl
  killed by a signal the first said the check was not run, the last that the token was refused (`exit -11`, measured on
  2026-12-11 on 498b715).
- `nucleo/mldsa.py`: `mldsa_private_class`. The module `mldsa` of `cryptography` is not the algorithm: the Linux wheel of
  47.0.0 has the first alone.
- A module may import another of the folder by a relative name (`openssl.py` uses `programs.run_program`).
- A copy made with 0.2.0 is `stale` for `nucleo_sync.py check` of 0.3.0, as at every version.
- CI: Linux and Windows on ARM64, macOS 15, macOS on Intel; gitleaks on the history and on the files.

## 0.2.0 — 2026-12-07

- `nucleo/jsonio.py`: `json_loads_strict(s, max_depth=512)`, `JsonRefused` (a `ValueError` with `reason`/`detail`),
  `REASONS` (12, closed), `MAX_INT_DIGITS`. Rule "Strict JSON" in README.md (RFC 8259, RFC 7493 I-JSON, read
  2026-12-07): duplicate names at any level, NaN/Infinity/-Infinity, non-finite numbers, integers over 4300 digits (or over a lower
  `sys.set_int_max_str_digits` of the caller),
  nesting over the bound, lone surrogates, noncharacters, a BOM, bytes not UTF-8 and text after the value are refused
  with the reason; no error repeats a value of the text. Measured on 0.1.1 (efa4308): `json_loads_bounded` accepts
  duplicates (also at depth and after escapes), NaN, -Infinity, 1e400 (read as inf), lone surrogates, noncharacters,
  a BOM in bytes and UTF-16; tests/test_jsonio_strict.py run against it fails the 9 tests of its class Refused (7 failures, 2 errors).
- `nucleo_sync.py`: the manifest is read with `json_loads_strict`. Reasons `manifest_unreadable:<reason of REASONS>`
  (was the exception class: `JsonTooDeepToRead` is now `too_deep`); `manifest_duplicate_key:<name>` as before, the name now cut
  at its first 64 characters.
- `json_loads_bounded` unchanged.

## 0.1.1 — 2026-11-29

- A secret given to the core does not come out of it (commits 16ca553..efa4308; DIFFERENZE.md).

## 0.1.0 — 2026-11-25

- First version (commit 4a21a48).
