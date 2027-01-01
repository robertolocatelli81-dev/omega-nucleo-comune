# omega-nucleo-comune

The common core of Roberto Locatelli's works. The works stay separate; the core lives here and `nucleo_sync.py`
copies it into each of them (vendoring), with a manifest of sha256 digests: every work stays installable alone, with
no new dependency, and its CI tells a copy that was changed or left behind.

Version 0.11.2. Standard library only (PyNaCl 1.6.2 or later, when installed, makes `ed25519_order.key_problem` faster; nothing needs it), Python >= 3.9, Linux, macOS and Windows. Licence Apache-2.0 (LICENSE, NOTICE).

| Module | Functions |
|---|---|
| `nucleo/programs.py` | `which_absolute(name)`: a program of an absolute PATH folder (on Windows one that names its drive), never the current folder; `run_program(argv, env=, timeout=)`: no shell (on Windows a `.bat` or `.cmd` file is refused: the system would run it through `cmd.exe`), the environment given and nothing else, stdin empty |
| `nucleo/arguments.py` | `private_keys(argv, public=())`, `repeats(text, keys)`, `KEY_AS_ARGUMENT`, `KeyParser` (0.11.2): a private key given on the command line by mistake, found before the command does anything. Rule "A private key on the command line" below |
| `nucleo/files.py` | `create_exclusive`, `create_private`, `private_tmpdir`: a random name, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, at most 64 tries and only on a name already taken; on Windows the access list of the owner alone, and a name the system reserves is refused; `read_regular(path, limit)` (0.7.0): the bytes of a regular file of at most `limit` bytes, a FIFO, a device or a folder refused without blocking, a file whose size or modification time changes while read refused (`ReadRefused`) |
| `nucleo/jsonio.py` | `json_loads_strict(s, max_depth=512)`: the loader for data from outside, under the rule "Strict JSON" below; `json_loads_bounded(s, max_depth=512)`: nesting refused by a linear scan before the parser, the same bound on every Python, every encoding json.loads reads and wherever the caller stands in its stack (no other rule: duplicates, NaN, a BOM in bytes pass as in json.loads) |
| `nucleo/openssl.py` | `run_openssl(args, env=, timeout=)`: openssl's answer, or `NotRun`; `anchors_above(...)`; `CHAIN`: the options of a chain check (`LOOSE`, 0.8.0: rule 2 alone, for certificates rule 6 has judged); `weak_token_signature(reply, at=)`, `SIGNER_DIGESTS` (0.5.0; `at` and the day of the digests of 224 bits, 0.8.0); `path_key_problem(certs, at=)`, `admitted_certificates(pem, at=)`, `token_with_admitted_certificates(reply, at=)`, `KEY_REASONS`, `ADMITTED` (0.8.0; the reasons `eddsa_point` and `rsa_key`, `RSA_MAX_BITS` and `RSA_WORK`, 0.9.0; `EDDSA_WORK`, 0.9.1); `rsa_key_problem(n, e, at=)` (0.10.0): rule 6 for an RSA key that is not in a certificate; `token_time(reply)`, `TokenTime`, `TokenTimeRefused`, `TIME_REASONS` (0.10.0): the time a token states and its accuracy, rule 7; `token_imprint(reply)` (0.11.0): what it covers; `token_read_whole(reply, folder, run)` (0.11.2): whether openssl reads the token as it came. Rule "A check by openssl" below |
| `nucleo/rfc3161.py` | `token_check(anchors, env=, timeout=, untrusted=)` (0.11.0): a function that checks a RFC 3161 token (`token_of(reply)`: the one of an authority's reply) and answers `verified`, `violated` or `not_established` with a word on why, also for the tokens `openssl ts -verify` does not read; `token_problem(token, signer, anchors, others, stands)`: the part of it for a work that verifies signature and path itself. Rules 9 and 10 of "A check by openssl" below |
| `nucleo/evidence_record.py` | `verify_record(der, objects, check_token, now)`, `read_record(der)`, `next_imprint(...)`, `append_stamp(...)` (0.11.0): an EvidenceRecord of RFC 4998 in DER, of any tool: read, verified, made and renewed. Rule "Evidence records" below |
| `nucleo/mldsa.py` | `mldsa_private_class(level)`: the private key class of `cryptography` for ML-DSA-44, -65 or -87 when the ALGORITHM is there, else None: the module `mldsa` can be there without it (the Linux wheel of 47.0.0) |
| `nucleo/isolation.py` | `run_isolation_test(argv_a, argv_b, env=, rounds=2000, wrapper_a=, wrapper_b=)`, `play(ask_a, ask_b)`, `chsh_statistic(records)`: do two parties pass information while they answer? Rule "Isolation by CHSH" below |
| `nucleo/registry.py` | `DEFAULT` (`omega-registry/1`), `Registry.signature_status(name, year)`, `allowed_until(name)`, `hash_function(name)`, `time_source_role(kind)`, `extended(version, ...)` (0.6.0): the closed, versioned lists of signature algorithms, hash functions and sources of time; `KEY_SIZES`, `key_size_until(family, bits)` (0.8.0): the days of the RSA keys of a certificate path and of the digests of a token's signature. Rule "Algorithms and sources of time" below |
| `nucleo/longterm.py` | `time_window(not_before, not_after)`, `verify_renewal(text, digest_of, check_stamp, now)`, `next_imprint(...)`, `append_link(...)` (0.6.0): a window of time, and the chain of time-stamps that keeps its upper bound when algorithms age (format `omega-renewal/1`). Rule "A window of time and its renewal" below |
| `nucleo/bell_beacon.py` | `verify_strand(text, pinned=)`, `verify_tixel(text, strand)`, `verify_run(strand, texts)`, `not_before(...)`, `CURBY_CHAINS` (0.6.0): offline check of the records of a Twine beacon such as CURBy. Rule "A Twine beacon" below |
| `nucleo/canonical.py` | `canonical_json_sorted_ascii` (the form of the current formats, NaN refused) and `canonical_json_jcs` (RFC 8785) |
| `nucleo/ed25519_order.py` | `key_problem(pub)`, `r_problem(sig)`, `strict_problem(pub, sig, key_cache=None)` (0.7.0): an Ed25519 public key or R that RFC 8032 5.1.3 does not decode, or of small order, or a key of mixed order, named before the library's equation. Rule "Ed25519 keys and R" below. From 0.8.0, with PyNaCl installed, a key libsodium's `crypto_core_ed25519_is_valid_point` takes is answered without the multiplication by L (2000 keys: 2.80 s, 0.164 s with PyNaCl 1.6.2; one machine, 2026-12-21), after that function has answered as `key_problem` on 17 keys at import (libsodium before 1.0.21, PyNaCl up to 1.6.1, does not, and is not used); any other key is answered by the Python code, with its reason |
| `nucleo/ed448_order.py` | `key_problem(pub)` (0.9.0): an Ed448 public key that RFC 8032 5.2.3 does not decode, or of small order, or of mixed order. Rule "Ed448 keys" below |

## A Twine beacon (rule of version 0.6.0)

`nucleo/bell_beacon.py` checks, offline, records of a beacon that publishes in Twine 1.0, the format of the CU
Randomness Beacon (CURBy, University of Colorado Boulder and NIST, https://random.colorado.edu): a chain record
(strand) and its pulses (tixels), each as the JSON text the beacon's HTTP API serves (`{"cid": ..., "data": {"content":
..., "signature": ...}}`, DAG-JSON). The network is only for saving them; the check reads saved files.

What is checked: the CID is the SHA3-512 (or another hash of `HASHES`) of the DAG-CBOR bytes of `data`; the signature is
a compact JWS (RFC 7515 §3.1) whose header is `{"alg":"RS256"}` and nothing else, whose payload is the multihash of the
DAG-CBOR bytes of `content`, signed with RSASSA-PKCS1-v1_5 SHA-256 (RFC 8017 §8.2.2, the whole encoded block compared)
by the key of the chain record, RSA of 2048 to 8192 bits, exponent 65537; a pulse names its chain; a run of pulses goes
index by index with `links[0]` = the CID of the pulse before. `pinned`, a chain CID, binds the key (`not_before`
refuses to answer without it, `not_pinned`): the CID of a chain
record is a hash of its content, key included. `CURBY_CHAINS` holds the CIDs of CURBy's chains read on 2026-12-18.

What it gives: a document that names the CID of a pulse was written after that pulse existed (a hash cannot be known
before its data; Twine documentation, "Time Ordering"): `not_before` returns the chain, the index, the CID and the
timestamp the beacon wrote, signed by the beacon and not proven by the check.

What it does not check: the Bell test behind a round of CURBy-Q (the payload is read as opaque data), whether the beacon
still runs, the keys' custody. `CURBY_STOPPED` names the chains that publish no more and the day of their last pulse,
as read on 2026-12-18; `SOURCES.json` pins the sha256 of the answer of CURBy-Q's last pulse, and the weekly
`sources-drift` job turns red when the chain has a new one. Read on 2026-12-18: the chains CURBy-Q (device-independent randomness from the Bell
test) and NIST-bell-experiment have their last pulse on 2025-08-22 (CURBy-Q index 84647, round 28298); CURBy-RNG, a
modified NIST beacon protocol without the Bell test, publishes every minute. The Bell test and its certification are
described in G. A. Kavuri et al., "Traceable random numbers from a non-local quantum advantage", Nature 642, 916-921
(2025), doi:10.1038/s41586-025-09054-3 (arXiv:2411.05247).

Closed: what the rule does not allow is `BeaconRefused` with `reason` one of `REASONS`, and the message names the
field, never a value. The JSON text is read by `json_loads_strict` (duplicate names refused). The keys of each level are
a closed list (the record, `data`, a chain's `content` and `key`, a pulse's `content`, a mixin), as in twine-rs
(`deny_unknown_fields`); the payload is open, as in Twine, and covered by the hash. In DAG-JSON an object with the name
`/` is a CID (`{"/": "b..."}`), bytes (`{"/": {"bytes": ...}}`, base64 without padding, one text for each value) or
refused. A CID is version 1, DAG-CBOR, base32 lower case without padding, varints in their shortest form, a hash of
`HASHES` (SHA2-256, SHA2-512, SHA3-256, SHA3-512) with its full length, and nothing after it. Any other `alg`
(`none`, HMAC, EC) is refused: twine-rs takes the algorithm the key names, this rule a closed list. One CID twice in
`links` is allowed (the skip list of CURBy-Q has it, pulse 84000). `links_radix` is 0 or 2 to 256 (twine-rs refuses
1). Integers outside [-2^64, 2^64-1] and floats that
are not finite are refused before any hash.

Sources, read on 2026-12-18: twine-protocol/documentation commit 1fe6af5 (GPL-3.0; read, not copied),
twine-protocol/twine-rs commit 648c132 (MIT; twine_lib v1 schemas, crypto/jws.rs, crypto/hash.rs; read, not copied),
the records of the live API. Terms: the NIST release of 2025-06-11 (updated 2025-06-23) calls CURBy "a free public
service" "for anyone to use"; no licence on the records was found on the beacon's site or in its repositories: the
tests here make their own records with their own key, and the records of CURBy are read from a folder outside the
repository (`NUCLEO_TWINE_VECTORS`), checked against the sha256 of the files read on 2026-12-18.

How long it holds: the signature of a pulse is RS256, a name of `nucleo/registry.py` (`not_before` returns it as
`signature_algorithm`, with `time_source` `twine/1.0`). Who can forge that signature can write a pulse with any
timestamp, and a document made earlier could name it. A pulse kept as a proof beyond the years of RS256 in the registry
is therefore time-stamped itself, and that stamp renewed (rule "A window of time and its renewal"): the record of the
pulse is the data, and the renewal shows that it existed while its signature could not be forged. Not measured: when
RSA of 4096 bits can be broken; the registry holds a schedule, not a forecast.

## Algorithms and sources of time (rule of version 0.6.0, registry `omega-registry/1`)

`nucleo/registry.py` holds three closed lists, with a version name. A name that is not in a list is refused with a
reason (`RegistryRefused`, `reason` one of `REASONS`), never read as another one, and the message does not repeat it.

| List | Names in `omega-registry/1` | What the registry says of each |
|---|---|---|
| signature algorithms | `RS256` `RS384` `RS512` `PS256` `PS384` `PS512` `ES256` `ES384` `ES512` `Ed25519` `Ed448` (quantum-vulnerable); `ML-DSA-44` `ML-DSA-65` `ML-DSA-87` and the twelve `SLH-DSA-<SHA2 or SHAKE>-<128, 192 or 256><s or f>` (post-quantum); `MLDSA65-ECDSA-P256-SHA512` `MLDSA65-ECDSA-P384-SHA512` `MLDSA65-Ed25519-SHA512` `MLDSA87-ECDSA-P384-SHA512` (composite, RFC 10073) | its family; `signature_status(name, year)`: `acceptable`, `deprecated` or `disallowed`; `allowed_until(name)`: the last year it is not disallowed, or `None` |
| hash functions | `sha256` `sha384` `sha512` `sha3_256` `sha3_384` `sha3_512` | the function of `hashlib` and the digest length. `md5` and `sha1`, in any spelling, are `weak_hash`; any other name `unknown_hash` |
| sources of time | `twine/1.0` `nist-beacon/2.0` `drand` (`not_before`); `rfc3161` (`not_after`) | which bound a proof from it gives: a document that names a beacon value was not written before it; a document under a time-stamp was not written after it |

The years. A quantum-vulnerable signature is `acceptable` to 2030, `deprecated` from 2031 to 2035 and `disallowed`
from 2036: NIST IR 8547, "Transition to Post-Quantum Cryptography Standards" (final, October 2026,
doi:10.6028/NIST.IR.8547, read on 2026-12-18; its initial public draft is of 2024-11-12), Table 2: ECDSA, EdDSA and RSA
"Deprecated after 2030, Disallowed after 2035". ML-DSA (FIPS 204, 2024-08-13) and SLH-DSA (FIPS 205, 2024-08-13),
Table 3 of the same report, have no end year. A composite signature of RFC 10073 (Proposed Standard, November 2026)
has none either: it is valid only if both parts are, so forging it takes breaking both. These years are a schedule a
public body has written, not a forecast of when an algorithm breaks; `disallowed` here means that this core does not
count such a signature as a proof any more, unless a renewal covers it. The hash functions are those of Table 8 of
the report with a collision strength of 128 bits or more; the registry gives them no end year, and
`long_term_hash(name)` says which have 384 bits or more.

Versions. An entry is never changed or removed. `DEFAULT.extended("<work>-registry/<n>", signatures=, hashes=,
time_sources=)` gives a registry with a new version name that adds entries (a name already there, a weak hash, a hash
`hashlib` does not have on every system, a digest under 32 bytes, a year of deprecation without a year of disallowance, or a version name
already used is `bad_extension`) and reads what was written under the versions it comes from (`reads(version)`). So a
work adds a new beacon, a new time-stamp kind or a new algorithm without a change of this core, and a document names
the registry it was written under. A change of a year (an algorithm found weak sooner) is a new version of this core,
with its date and source.

Key sizes (0.8.0). `KEY_SIZES` gives, for the RSA keys (`RSA`, `RSA-PSS`) of a certificate path and for the ten digests
of a token's signature (`SHA-224` ... `SHA3-512`, rule 5), the first day on which a size is no longer reliable (None: no such day), and `key_size_until(family, bits)` reads it (`NEVER` under the smallest size of a family, 1024 bits for RSA, and at every size for SHA-512/224 and SHA3-224;
another family is `unknown_algorithm`). It is one table of this version of the core, outside the versions of `extended`; rules 5 and 6 of "A
check by openssl" use it, and say where the days come from.

## A window of time and its renewal (rule of version 0.6.0, format `omega-renewal/1`)

A window. A beacon value named in a document gives "not written before"; a time-stamp over the document gives "not
written after". `time_window(not_before, not_after)` (seconds since 1970, UTC) returns the two and their distance;
a lower bound above the upper one is `empty_window`: one of the two proofs is wrong and neither is believed.

Renewal. A time-stamp is a signature, and its algorithms age. `nucleo/longterm.py` checks a list of time-stamps over
the same data in which each one covers the data again and every earlier one, after the procedure of RFC 4998
(Evidence Record Syntax, Proposed Standard, August 2007; read on 2026-12-18 on rfc-editor.org, not obsoleted or
updated), section 5.2, always in its stronger form (the Hash-Tree Renewal: the data are hashed again, so a link may
change the hash function), and its section 5.3, step 2 ("Each Archive Timestamp MUST be valid relative to the time
of the following Archive Timestamp"). The container is JSON: this module does not read or write the ASN.1
`EvidenceRecord` of RFC 4998, and a record of another tool is not read by it. `nucleo/evidence_record.py` does both
(rule "Evidence records").

The document is strict JSON, an object with exactly `format` (`"omega-renewal/1"`), `registry` (a version the
registry in use reads) and `links`, a list of 1 to 64 objects with exactly `hash` (a hash of the registry), `kind` (a
source of time whose role is `not_after`) and `token` (1 to 65 536 bytes in base64 with padding, the one text of
those bytes). What link number k stamps:

- k = 0: `H(data)`, as an ordinary time-stamp over the data does, so that a stamp a work already holds is link 0;
- k > 0: `H("omega-renewal/1" || 0x00 || H(data) || H(L(token 0) || token 0 || ... || L(token k-1) || token k-1))`,
  where `H` is the hash of link k and `L` the length of a token on 8 bytes, big-endian. Here `H` has 384 bits or
  more (`sha384`, `sha512`, `sha3_384`, `sha3_512`; `Registry.long_term_hash`): ETSI TS 119 312 V2.1.1 (2026-06),
  clause 5.2.2, "For hybrid digital signatures and long-term archiving (> 20 years): SHA-384, SHA-512, SHA3-384, and
  SHA3-512 should be used". A renewal over a hash of 256 bits is refused (`hash`), when it is built and when it is read.

`verify_renewal(text, digest_of, check_stamp, now)` takes from the caller the digests of the data
(`digest_of(hash name)`), the time of the check (`now`; the module reads no clock) and the function that verifies one
token: `check_stamp(kind, token, hash name, imprint)` returns the token's time and the registry names of every
signature it rests on (the token's own and each certificate's up to the anchor), or `None`. The module does no
cryptography but hashing, opens no file and starts no program. It refuses (`RenewalRefused`, `reason` one of
`REASONS`, the message names a field or a position and never a value): a token that does not hold over its imprint
(`bad_stamp`), an algorithm outside the registry (`algorithm`), a time before the one of the link before (`order`) or
after `now` (`future`), a link whose algorithms were already disallowed in the year of the next link
(`renewed_too_late`), a last link disallowed in the year of `now` (`expired`). It returns `not_after` (the time of the
first token), `links`, `last_stamp`, `renew_by` (the last year in which a new link is still in time, or `None`) and
`deprecated` (algorithms of the last link deprecated at `now`). `next_imprint` and `append_link` build the next link;
they do not ask a time-stamp authority: the work does, with its own rule "A check by openssl".

What it does not give: a proof that the authority's clock was right, a lower bound (that is the beacon), or any
bound once a link was renewed too late. Measured on 2026-12-18 with RFC 3161 tokens made and verified by OpenSSL
3.0.22 (`tests/test_longterm.py`, `RealTokens`): two links, the second over SHA-512, hold in 2035 and are `expired`
in 2036, since the tokens of that test are RSA. No time-stamp authority with a post-quantum signature was used:
none is in these tests.

## Isolation by CHSH (rule of version 0.4.0)

Two parties (programs, sandboxes, agents behind an API) are treated as black boxes. Each round the tester draws two fresh
bits with `secrets`, gives x to A alone and y to B alone, and reads one bit from each. Parties that do not communicate
during the round have an expected CHSH value S of at most 2, whatever they agreed before and whatever they remember (a
run can land above 2 by chance: the verdict is not S > 2); parties that pass the other's bit reach up to 4. A round is
won when a XOR b = x·y; parties that do not communicate during the round win it with probability at most 3/4 given
every earlier round, so `p_local` = P(Bin(rounds, 3/4) >= wins), summed term by term (within 2e-8 of the exact
value, relative), is a valid p-value also with memory and a shared seed (R. D. Gill, arXiv quant-ph/0110137). The
verdict `leak` is `p_local < alpha` (1e-6 by default). A channel that leaves each answer alone unbiased
(b = a XOR x·y) is invisible to a check of the marginals P(b|x), P(a|y) and seen by S. The opposite case has its own
verdict: an answer that copies the other's bit (b = x) stays at S = 2 and moves the marginals; `signalling` is
`p_signal < alpha`, an Azuma-Hoeffding bound on the marginals, valid with memory too (`marginal_z_*` are the Gaussian
reading of the same two comparisons). Isolation holds when `leak` and `signalling` are both False.

How many rounds, at alpha 1e-6: a channel used in every round is seen from 49 rounds on; one used in half the rounds
is seen in about half the runs of 250 rounds, one used in a quarter of them at 1040, in a tenth at 6700 (`p_local` at
the expected number of wins; in 400 simulated runs each, `leak` in 220, 186 and 200).

Where it comes from: the CHSH bound as an audit for a covert channel between parties that may share data, weights or
seeds is in A. A. Merlet Echavarria, "The Locality Gap: Bell-Inequality Audits for Covert Coordination Between
Ostensibly Isolated AI Agents" (SSRN 7634239, posted 2026-10-20; replication package doi:10.5281/zenodo.23425005),
on simulated agents, with the same binomial test; Bell statistics as a way to pick up the unfair use of insider
knowledge are in Gallus, Blasiak, Pothos, Entropy 24 (2022) 364; a Bell test as a check of signalling between qubits
is in Tabia et al., arXiv:2503.18949. This
module runs the test on programs over pipes, with or without a sandbox in front of each.

Closed: an answer is exactly the line `0` or `1` (one CR before the LF allowed), one per round; another line, a line
nobody asked for (two in a round, one before the first bit, one after the last answer), a party that stops or one
slower than `round_timeout` is `IsolationRefused` with `reason` one of `REASONS`; a record of `chsh_statistic` is a
tuple or a list of four ints 0 or 1 (`True`, `1.0`, `"0"` refused). The bounds are for bits drawn uniformly: records
whose four (x, y) counts no uniform draw gives (less than once in 1e9) are refused, not judged, since with a biased
draw constant answers would be called a leak. A program is an absolute path to a file or a bare name on an absolute
PATH folder, never a shell, never a `.bat`/`.cmd` on Windows; the environment is the one given. Arguments are checked
before a program starts. On return and on every refusal both programs are stopped: on POSIX each runs in its own
process group and the whole group is stopped (a sandbox's child, a helper), except a process that leaves the group; on
Windows each runs in a job object and the whole job is stopped (a child cannot leave it), except a process the program
started in the instants before it entered the job and a process it had another one start (WMI, the Task Scheduler, a
service), which is not its child.

Measured on Linux on 2026-12-13: a channel through a file in `/tmp` gives S = 4 with flat marginals; the same pair
with B under `bwrap --tmpfs /tmp` gives S = 2 (both in tests/test_isolation.py); a channel through CPU time with both
parties on one core (`taskset -c 0`, the parties of the prototype) gives S from 2.4 to 3.5 from one run to the next,
with the load of the machine, and `leak` at 1200 rounds (S = 3.0, and 3.0 with B under bwrap): bwrap does not isolate
a shared core.

## A private key on the command line (rule of version 0.11.2)

A private key typed, or expanded by the shell (`$(cat key.pem)`), in the place of a file's name, of a value or of a
subcommand comes out of the errors of argparse, out of a receipt that names the file it did not find, and stays in logs.
`nucleo/arguments.py` finds it in the arguments before the command reads or writes anything.

1. **Refused, never cut.** A command that gets such an argument where it takes none as public ends with its error of use
   and does not repeat it: `KEY_AS_ARGUMENT` is the text. An outcome is never searched nor changed: a seed and a digest have
   one form, and cutting the argument out of an outcome takes true digests out of it.
2. **The forms.** A PEM, whole or cut, of any label; 43 or more base64 or base64url digits with letters of both cases, or
   43 or more hexadecimal digits, in one run (`0x`, `-` and `_` allowed), in groups with white space between them (one letter at
   least), or in lines of one length; 31 or more bytes one by one (`4f:5b:`, `0x4f, 0x5b`, a list of decimal numbers); a secret seed of Stellar. Also
   split into many arguments, when the pieces are a PEM with its BEGIN line, groups or bytes.
3. **Not a key:** a path that is there; a new name made of letters, digits and `_ . + ~ -` in a folder that is there
   (`./NAME` is the way to ask for a name with the form of a key); a run with a `.` beside it. Of any other name in such a
   folder the name is looked at, without the folder (there `./` does not help: another name does), and of `NAME=VALUE` the two
   apart.
4. **Public values are named by the command:** `public` lists the options (or the places) whose value may have that form: a
   public key, a digest, a key id. Every option and every place of a work is in that list or in a list of the others kept by
   a test, so that a new one turns the test red. A PEM is refused there too.
5. **Errors.** A public value that an error of argparse would repeat is not repeated either (`KeyParser`): there nothing
   says that it is what the user meant.

Not recognised, and to be said by the work: a seed typed where a public value of the same form goes; base64 lines of a key
without its BEGIN line, each an argument of its own; a key after a `.` or a letter (`a.jsonKEY`), or that is the whole name of a file in a
folder that is there (`FOLDER/KEY`); base64 with a `/` and letters of one case; secrets shorter than 43 characters (the 40 of an AWS secret
key, a seed of the XRP Ledger) and words (BIP-39); keys in base32 or bech32, of one case (age, Nostr), but the one of Stellar;
hexadecimal groups with another mark between them (`4f5b:6c7d:`), or a key with an escape inside it (`%20`). An argument is visible to other processes of the machine, and stays in the
history of the shell, whatever the command does. Refused as a key though it is none: a long name or path with letters of both
cases and no extension, of a file that is not there (two long words with a space between them too), and a number of 43 or more
digits. A work that takes such a value names it as public.

## Strict JSON (rule of version 0.2.0)

`json_loads_strict` reads a JSON text from outside under this rule, closed: what it does not allow is refused with
`JsonRefused` (a `ValueError`), whose `reason` is one of `REASONS`; nothing is accepted in silence and nothing else is
raised for a `str` or `bytes` input; the error repeats no value of the text
(`tests/test_secrets.py`, class JsonLoadsStrict). Sources, read on the datatracker / RFC Editor on 2026-12-07: RFC 8259 (status
Internet Standard, December 2017, not obsoleted or updated) and RFC 7493 I-JSON (Proposed Standard, March 2015, not
obsoleted or updated).

| Input | Reason | Where the rule comes from |
|---|---|---|
| not `str`, `bytes` or `bytearray` | `input_type` | ours |
| bytes that are not UTF-8 | `not_utf8` (UTF-16/32 text that happens to decode as UTF-8 has NULs: `not_json` or `trailing_data`) | RFC 8259 §8.1 (MUST be UTF-8 between systems), RFC 7493 §2.1 |
| a byte order mark (bytes EF BB BF, or U+FEFF first in a str) | `bom` | RFC 8259 §8.1: MUST NOT add one; a parser MAY ignore it, here it is refused |
| not JSON text (grammar of RFC 8259; control characters in strings included; from 0.11.1 on every Python also a digit that is not 0-9 in a number, and an escape `\u` that four of 0-9, A-F, a-f do not follow: the json of Python without its C module read them up to Python 3.11) | `not_json` (`1６` alone: `trailing_data` with the C module of json, `not_json` without it) | RFC 8259 §2-§7 |
| anything but whitespace after the value | `trailing_data` | RFC 8259 §2 |
| a member name twice in one object, at any level, after escapes (`"a"` = `"\u0061"`) | `duplicate_key` | RFC 8259 §4 says SHOULD be unique; RFC 7493 §2.3 MUST: here MUST |
| `NaN`, `Infinity`, `-Infinity` | `non_json_constant` | RFC 8259 §6 (not permitted) |
| a number that is not finite as a binary64 (`1e400`) | `number_not_finite` | RFC 7493 §2.2; Python would read inf |
| an integer of more than 4300 digits (`MAX_INT_DIGITS`) | `integer_too_long` | ours: Python's default limit (CVE-2020-10735), checked before `int()` and the same on 3.9; a caller that lowered `sys.set_int_max_str_digits` gets the same reason over its own limit |
| nesting deeper than `max_depth` (512 by default) | `too_deep` | ours: the bound of `json_loads_bounded`, by the same linear scan |
| a lone surrogate (`"\ud800"`, or the character in a str) in a name or a string | `lone_surrogate` | RFC 7493 §2.1 |
| a noncharacter (U+FDD0-U+FDEF, U+xFFFE, U+xFFFF) in a name or a string | `noncharacter` | RFC 7493 §2.1 |

Allowed and kept as they are: any JSON value at the top, whitespace around it, integers exact up to 4300 digits (or up to a lower limit the caller set in the process)
(beyond ±(2^53-1) RFC 7493 §2.2 says only that a receiver may not keep them exact: a work that needs that bound checks
it after reading), floats as Python floats.

## A check by openssl (rule of version 0.3.0)

1. **An answer, or no check.** openssl that is absent, does not start, gives no answer in time, ends by a crash (a signal; on
   Windows an NTSTATUS error, 0xC0000000 or more) or does not know an option of `verify` or `ts` made no check: `NotRun`, whose
   `reason` is one of `NOT_RUN`. It says nothing of the input, and the work reports "not checked here", never "not valid".
   `ts -verify` has answered only when it wrote its verdict (`Verification: OK` or `Verification: FAILED`): with a
   configuration file it cannot read, openssl exits 1 as for a refusal (measured with 1.1.1w, 3.0.22 and 3.5.10). `verify` has
   accepted only when it wrote `: OK`: LibreSSL 4.4.1, with `OPENSSL_CONF` on the configuration of OpenSSL 3, does nothing and
   exits 0. Its exit 1 is a file of anchors it could not load, and 2 a refusal. An option is unknown when the FIRST words
   on stderr say so (OpenSSL 1.1.1 and 3.x each in its own words, LibreSSL 4.4.1 with its usage alone), after the warning of
   LibreSSL on its configuration file or of ld.so: later lines can repeat text of the token. The error names the command, never its arguments
   or what openssl wrote.
2. **No link signed with MD5 or SHA-1.** `CHAIN` is `-auth_level 2 -propquery ""` (level 1 up to 0.7.0; rule 6), for
   `openssl verify` and `openssl ts -verify`: OpenSSL 1.1.1 accepts SHA-1 at level 1 (measured with 1.1.1w), does not know
   the second option, and is so `NotRun`. The
   signature of an anchor on itself is not read. A system policy that allows SHA-1 (Red Hat's crypto-policies) prevails for
   SHA-1, not for MD5. A work that accepts SHA-1 and says so leaves these options out, and does not use `anchors_above`.
3. **The order of the anchors does not hide a chain.** openssl builds a chain on one certificate of the issuer's name, and
   which one is not the order given on every system. When a check is refused, `anchors_above` gives the file of ONE path of
   anchors, from the certificate to a root of the file (the shortest), so that no two certificates of one CA are left to choose
   from, and a limit of one (pathlen, name constraints) does not hide the other; the work runs its WHOLE check again on
   it. It gives no verdict, and nothing the caller did not supply is trusted.
   The certificates inside a token stay in its order: two of one name there can still decide.
4. **A subset never drops a refusal.** `anchors_above` gives None, and the first answer stands, when the file has fewer than
   two certificates, when it holds any PEM block but `CERTIFICATE` / `X509 CERTIFICATE` (a `TRUSTED CERTIFICATE` can carry
   `openssl x509 -addreject`), when a `-----BEGIN` does not start its line, when openssl cannot load the file, and when no
   path reaches a root (256 paths are tried, at most) or the path is the whole file.
5. **No token signed over MD5 or SHA-1** (0.5.0; the digests of 224 bits have a day since 0.8.0). `CHAIN` looks at the
   certificates, not at the token's own signature: a
   token of `openssl ts -reply` with `signer_digest = sha1` passes `ts -verify` with it (measured with OpenSSL 3.0.22 on
   2026-12-17). Before `ts -verify` the work calls `weak_token_signature(reply, at=)`; a reason refuses the token. It reads every
   SignerInfo (RFC 5652 §5.3) as DER: a digestAlgorithm that is not SHA-2 or SHA-3 (`SIGNER_DIGESTS`, a closed list of ten
   identifiers, each with its name) is a reason, and so is one it cannot read. MD2, MD4, MD5 and SHA-1 are named; anything else is named by
   its identifier, because openssl reads sha1WithRSAEncryption written there as SHA-1 and md5WithRSAEncryption as MD5
   and verifies the token (measured with OpenSSL 3.0.22 on 2026-12-17).
   - SHA-224 is legacy (0.8.0): admitted on a day `at`
     ("YYYY-MM-DD", the day of the check or of a proof of existence, as in rule 6) before 2029-01-01, a reason from that
     day. A token signed over SHA-224 is thus taken up to 2028-12-31; from 2029-01-01 it passes only with a proof of
     existence from before that day: under ETSI EN 319 102-1 V1.4.1 (2024-06), clause 5.2.8.4.1, the answer is then
     INDETERMINATE, CRYPTO_CONSTRAINTS_FAILURE_NO_POE, not "not valid". The other seven digests are admitted on every day.
     The days are `registry.KEY_SIZES`, the table of the days of RSA, read by `registry.key_size_until`.
   - Sources, read on 2026-12-21. ETSI TS 119 312 V2.1.1 (2026-06), clause 5.1, Table 1: SHA-224 "L[2028]", a legacy
     mechanism phased out no later than 2028-12-31 (clause 3.4, "L[yyyy]"); clause 7.3, Table 4: sha224-with-rsa "L[2028]". EU DSS 6.5.2,
     `constraint.xml`, `AlgoExpirationDate`: `<Algo Date="2029-01-01">SHA224</Algo>`; that element has
     `UpdateDate="2026-11-01"` and `LevelAfterUpdate="WARN"`, so for a date after its update, as this one, DSS's default
     policy gives a warning from that day, not a failure (DSS 6.5.2 cookbook, "AlgoExpirationDate";
     `DigestAlgorithmAtValidationTimeCheck.getLevel`): here the day is a reason. TS 119 312 clause 3.4 adds three years to
     the end dates of ECCG (2025 + 3), and the machine-readable file of V2.2.1 (ETSI forge, tag `v2.2.1` of 2026-12-08;
     the document itself not yet on etsi.org on 2026-12-21) keeps SHA224 with the end 2029-01-01. Our day is that of DSS
     and of Table 1 of TS 119 312. It is not the year 2025 of ECCG "Deprecated ACM mechanisms" version 1.0 (December 2026:
     "SHA-2 (h= 224 bits) (SHA-224, SHA-512/224)", end of the legacy period 2025): ACM is "primarily addressed to developers and
     evaluators" (section 1.1: the mechanisms "ready to be accepted by all national cybersecurity certification
     authorities"), that list says it "should not be interpreted as an official blacklist", and neither gives a day
     for checking what was signed before. The informative Annex D of TS 119 312, Table D.1,
     suggests "< 2026-01-01" for SHA-224 when validating in the past, as Table D.2 does for RSA under 3000 bits: here, as
     for RSA in rule 6, the normative Table 1 and DSS's default policy prevail. In Italy the guideline of ACN "Linee guida
     funzioni crittografiche - Funzioni di hash" version 1.1 (2026-05-12), section 6, does not recommend the versions of
     224 bits ("non sono raccomandate in via precauzionale") and gives no day for checking.
   - SHA-512/224 and SHA3-224 are a reason on every day (0.8.0, "admitted on no day"). TS 119 312 clause 5.1 says
     the list of Table 1 "shall be used", and neither is in it (nor in the machine-readable file of V2.2.1); DSS's
     default policy leaves SHA3-224 out ("Not referenced in ETSI/SOGIS") and does not name SHA-512/224, so DSS refuses
     both on every day too. They have the 112 bits of collision strength of SHA-224 (ACN version 1.1, Table 1), and the
     ECCG list "Deprecated ACM mechanisms" puts SHA-512/224 with SHA-224, but where a written standard says what to do,
     it is followed.
   - SHA-512/256 is taken on every day, though it is not in Table 1 of V2.1.1 either and DSS's default policy does not
     name it (here different from DSS): clause 5.2.1 of V2.1.1 names it ("SHA3-256 or SHA-512 should be used instead"),
     ECCG ACM v3.0 agrees it ("A"), and the machine-readable file of V2.2.1 puts it in Table 1 as "R".
6. **Every key of the path is admitted** (0.8.0). The key of every certificate of the path, the signer's, each
   intermediate's and the anchor's, is judged on the day `at` ("YYYY-MM-DD") the caller gives: the day of the check
   when there is no proof of existence, the day of the proof when there is one (with a renewal `omega-renewal/1`,
   `nucleo/longterm.py`, the time of the next link).
   - Admitted on every day: RSA (`rsaEncryption` or `id-RSASSA-PSS`) of 3000 bits or more; ECDSA on a named curve,
     P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1 or brainpoolP512r1, with a point of that curve's length;
     Ed25519 and Ed448; ML-DSA-44, -65 and -87; SLH-DSA of 192 and 256 bits (the eight pure parameter sets).
   - RSA of 1900 to 2999 bits (legacy): admitted on a day before 2029-01-01. An RSA key of 2048 bits is thus admitted
     up to 2028-12-31; from 2029-01-01 it is `weak_key`, and a token on such a chain then passes only with a proof of
     existence from before that day.
   - RSA of 1024 to 1899 bits: admitted on a day before 2019-10-01; under 1024 bits, on no day.
   - Every RSA key has an exponent e with 2^16 < e < 2^256 (an even e, and e = 1, are `rsa_key`, below). The reason of
     another e is `weak_key`, and since 0.10.0 its message says "its RSA exponent is not over 2^16 and under 2^256"
     before the list of what is admitted: up to 0.9.1 the message of a 2048-bit key with e = 3 was the list alone. The
     reason is not a new one: a work runs its second check only when every reason is `weak_key` (below), so another
     word there would change its answers. `admitted_certificates` and `token_with_admitted_certificates` give reasons
     without messages, as before: `path_key_problem([der], at=)` on a certificate left out gives the message.
   - An RSA key that is not in a certificate (a JWK of RFC 7517, a PEM public key) is judged by `rsa_key_problem(n, e,
     at=)` (0.10.0): the same rule, reasons and messages, for `rsaEncryption`, by the same code. n and e are int, not
     bool (else `TypeError`); a negative one is `not_read`; zero is even, so `rsa_key`. The work of one call is bounded:
     n over 8192 bits is refused before any arithmetic on it, e is only compared. A work that judges many keys sets
     their number: `RSA_WORK` counts the keys of the other three functions, not of this one.
   - Anything else is refused on every day: another curve (secp256k1, P-224, FRP256v1), explicit curve parameters, DSA,
     HashML-DSA, HashSLH-DSA, SLH-DSA of 128 bits, LMS, HSS, XMSS, an algorithm not named, a key not read. Some of
     these are agreed and not supported here, and so refused as well: DSA with log2(p) >= 3000 and log2(q) >= 250 (ACM
     v3.0 sections 4.2 and 5.2), XMSS, LMS and HSS (ACM v3.0 section 5.2; ETSI TS 119 312 V2.1.1 clause 6.2.2.7),
     FRP256v1 (below), and HashSLH-DSA in certificates (ETSI TS 119 312 V2.1.1 clause 6.2.2.6, with a pre-hash of at
     least 192 bits of collision resistance). For them `weak_key` means "not admitted by this core", not "weak".
   The days of RSA are `registry.KEY_SIZES`, read by `registry.key_size_until`. Sources, read on 2026-12-21: ECCG
   "Agreed Cryptographic Mechanisms" v3.0 (December 2026, published by ENISA), section 4.1 (RSA agreed with n >= 3000
   and log2(e) > 16; 1900 to 2999 bits "not agreed", a deadline set on a national level, Note 32-LegacyRSA. In Italy
   the technical rules of AgID, version 1.1, adopted by determination 121/2019, section 3.1, leave qualified providers
   free to use the algorithms and key lengths "adeguati" to Regulation (EU) No 910/2014, Article 24(2)(e); the
   guideline of the national cybersecurity agency ACN, "Linee guida funzioni crittografiche - Firme digitali" version
   1.0 (2026-05-12), calls RSA of 2048 bits obsolete from January 2026 and recommends at least 3072 bits, for the keys
   that sign, and gives no day for checking what such keys signed (Law 90/2024, Article 9, asks some public bodies to
   verify that their software follows ACN's guidelines). No Italian text read gives a day for the check, so the day
   2029-01-01 above is that of EU DSS 6.5.2), the agreed
   elliptic curves of section 4.3 and the signature schemes of section 5.2 (EdDSA, ML-DSA, SLH-DSA at security levels 3
   and 5, Note 53; Note 52 asks that ML-DSA be combined with a classical scheme: here an ML-DSA key alone is admitted,
   as a key of the path, and the combination is the work's); the companion "Deprecated ACM mechanisms" version 1.0
   (December 2026: "RSA with n < 3000", 2025). Commission Implementing Regulation (EU) 2025/1929, Annex, TIS-7.6.2-05A (the keys of a qualified
   time-stamping unit follow those mechanisms) and (EU) 2025/1942, VPR-B-16 (so does a qualified validation service).
   ETSI TS 119 312 V2.1.1 (2026-06), clause 6.2 and clause 8.4 (RSA of 1900 to 2999 bits L[2026]: no new certificate
   after 2026-12-31, and those issued until then end by 2028-12-31). ETSI TS 119 172-1 V1.1.1 (2015-07), Table A.3: the
   "CA certificate in a valid chain" is one of the objects with a minimum key size and an expiration date. The
   encodings: RFC 8017, RFC 4055, RFC 5480, RFC 5639, RFC 8410, RFC 9881 and RFC 9909. FRP256v1 is agreed, but neither
   OpenSSL 3.0.22 nor `cryptography` 50.0.1 reads it (measured): it is not supported here, and refused. Chains on
   brainpoolP256r1, P384r1 and P512r1 verify with OpenSSL 3.0.22 at `-auth_level 2` and with `cryptography` 50.0.1, and a
   root of the same name and another key is refused by both (measured).
   Compared with EU DSS 6.5.2, the validation library of the European Commission (LGPL-2.1; its default policy
   `constraint.xml`, `Cryptographic` with `Level="FAIL"`, but `LevelAfterUpdate="WARN"` for a date after its
   `UpdateDate` 2026-11-01, as 2029-01-01 and 2035-01-01: there DSS warns, here it is a reason; read, no code copied): the same days for RSA of 1024 to 2999
   bits; DSS ends RSA of 3000 bits or more on 2035-01-01 when the signature is made with the padding of PKCS #1 v1.5
   (`sha256WithRSAEncryption` and the like), and never when it is made with RSASSA-PSS: that day belongs to the algorithm of a
   signature, not to the size of a key (ETSI TS 119 312 V2.1.1, clause 3.4 and Tables 2 and 4: RSA-PKCS#1v1_5 is "L", a
   legacy mechanism "with a deprecation/phasing out date of 31.12.2034 and which might be extended", and RSA-PSS is "R";
   ECCG ACM v3.0, section 5.2, agrees both, "A", and gives neither a day). This core reads the key of each certificate
   and not the algorithm its signature is made with: here an RSA key of 3000 bits or more has no end under either
   padding, and the day of PKCS #1 v1.5 is not applied by this version; DSS
   takes RSA of 786 to 1023 bits up to 2010-08-01, here never; DSS takes ECDSA by its size alone (256 bits or more,
   no date), so secp256k1 too, here only the agreed curves; DSS's default policy leaves EdDSA out ("Not referenced in
   ETSI/SOGIS"), and ML-DSA and SLH-DSA, here they are taken, as ACM v3.0 section 5.2 lists them. NIST SP 800-131A Rev. 2
   (March 2019, final; Rev. 3 is an initial public draft of October 2024, read on csrc.nist.gov on 2026-12-21), Table 2,
   verification: RSA of 2048 bits or more "Acceptable", 1024 to 2047 bits "Legacy use".
   - An Ed25519 or Ed448 key is admitted only when it is a point of the subgroup of order L (0.9.0): one of 32 or 57
     octets (another length is `weak_key`, as before) that RFC 8032 does not decode, of small order or of mixed order (`ed25519_order.key_problem`, `ed448_order.key_problem`: rules
     "Ed25519 keys and R" and "Ed448 keys" below) is `eddsa_point`, on every day. The key 01||0^31 of Ed25519 and the
     key (1, 0) of Ed448 take, under OpenSSL 3.0.22 and `cryptography` 50.0.1, one signature on every message (R of
     small order, S = 0): a root with such a key "signs" any certificate and any CRL, made by one without its private key
     (measured on 2026-12-22, `tests/test_openssl.py`, `test_rule_6_refuses_an_eddsa_anchor_anyone_signs_under`, and
     with an RFC 3161 token in cryptovalid-opencore). This holds for the key of every certificate of the path, the root
     or anchor included, and for the key of the certificate of the issuer of a CRL: a work that reads a CRL calls
     `path_key_problem` on that certificate. No proof of existence keeps such a key: signatures under it prove nothing
     on any day. RFC 8032 5.1.7 and 5.2.7 let a verifier check the cofactored equation, under which these keys verify;
     ETSI TS 119 312 V2.1.1 clause 6.2 and ECCG ACM v3.0 section 5.2 agree EdDSA (Ed25519 and Ed448), so both stay in
     the list, with this rule. A signature of a certificate with R of small order under a key of the subgroup needs no
     rule here: one without the private key does not make it verify (OpenSSL 3.0.22 and `cryptography` 50.0.1 took none
     of the 8 small-order R of Ed25519 and the 4 of Ed448 with S = 0, S = 1 and a random S: 72 checks, measured on
     2026-12-22). The holder of the key does, with S = k*s (R the neutral point for Ed25519, R = (1, 0) or (-1, 0) for
     Ed448: taken by both, measured), and signs what it wants anyway; that signature gives its secret scalar to every
     reader (s = S/k mod L).
   - An RSA key (`rsaEncryption` or `id-RSASSA-PSS`) must pass, on every day and before its size is judged, the
     plausibility tests of NIST SP 800-89 (November 2006, final; its page on csrc.nist.gov, read on 2026-12-22, names
     no revision and no withdrawal; PDF sha256 5fe82a3a38701547d96f3f0e810b7df5637d5c6723b7c30e17bc9caf4b613810),
     section 5.3.3, tests 3 to 5: the modulus n and the exponent e odd, n composite and not a power (no b >= 2, c >= 2
     with n = b^c, step e), no factor of n under 752 (step f); and e is not 1 (test 2; e = 1 is outside the range of FIPS
     186-5). Otherwise the reason is `rsa_key` (0.9.0), message "its RSA key is refused (<why>)" (or RSA-PSS), why one
     of `modulus_too_large`, `exponent_even`, `exponent_one`, `modulus_even`, `modulus_small_factor`,
     `modulus_not_composite`, `modulus_power`, checked in this order. Not `weak_key`: no proof of existence keeps it.
     Under a prime modulus, a power of a prime or a small prime times a prime anyone computes the private exponent, and
     under e = 1 the signature is the padded digest: roots made so (3072 bits: a prime, the square of a prime of 1536
     bits, 3 times a prime; e = 1 on a real modulus) and a leaf signed with the exponent so computed pass `openssl
     verify` at `-auth_level` 1, 2 and 3 (OpenSSL 3.0.22), and but for e = 1 `verify_directly_issued_by` of
     `cryptography` 50.0.1 (measured on 2026-12-22; `tests/test_openssl.py`,
     `test_rule_6_refuses_an_rsa_anchor_anyone_signs_under`, writes in its log whether openssl takes each); with 2 times
     a prime both refuse the leaf. These are plausibility tests, not a validation of the key: SP 800-89 5.3.3 says that
     an adversary can construct a key that passes them, and gives no full validation of an RSA public key. Measured on
     2026-12-22: a root of 3072 bits whose modulus is 757 or 1009 times a prime, a prime of 64 bits times a prime, or
     two primes of 1536 bits less than 1000 apart (factored by trial division or by Fermat's method) passes the tests
     here, and a leaf signed with the exponent so computed passes `openssl verify` at levels 1, 2 and 3 and
     `verify_directly_issued_by`: a factor over 751 and factors near each other are not judged here. An INTEGER of the
     key written without its leading zero octet is read without a sign, as openssl reads it (a root with a prime
     modulus written so passes `openssl verify`), and the tests come first: it is `rsa_key` when it fails them, and
     `weak_key`, as before, when it passes. FIPS 186-5
     (February 2023, in force; its page names errata to come, planning note of 2026-12-18) sends a verifier to SP 800-89
     for the validity of a public key (sections 3.3 and 5.2, item 8) and gives e odd, 2^16 < e < 2^256 (Appendix
     A.1.1, criterion 1(b)); NIST SP 800-56B Rev. 2 (March 2019, reaffirmed on 2026-01-06), section 6.4.2.2, takes the
     same tests of SP 800-89 5.3.3 for keys of key establishment. Tests 1 and 2 (the size of n, the range of e) are the
     days and the range above (`weak_key`). How each test is made here: compositeness by the Miller-Rabin test of FIPS
     186-5 Appendix B.3.1 with the one base 2 in place of bases from a random bit generator: a prime passes it, so a
     prime modulus is always refused; a composite it does not show composite (a strong pseudoprime to the base 2, as
     1373653 = 829 * 1657) is refused as well, the error only ever on the side of a refusal (2387797 = 773 * 3089
     as well); n = 1 is not composite either. A power by the integer c-th root of n for c = 2 and every odd prime c
     up to the bit length of n over 9 (the root, without a factor under 752, is at least 757, over 2^9). The small
     factors by the GCD of n with the product of the 132 odd primes from 3 to 751: the decimal r printed in SP 800-89
     5.3.3 is the product of the 131 from 3 to 743 (751 does not divide it; measured on its PDF), while the test and
     the note there say "smaller than 752" and "from 3 to 751": the test and the note are followed. A modulus
     over 8192 bits is `rsa_key` (`modulus_too_large`) without the tests: the test of compositeness takes one modular
     exponentiation: with the test of powers 0.023 to 0.025 s at 2048 bits, 0.074 to 0.081 s at 3072, 0.17 to 0.19 s
     at 4096 and 1.3 to 1.5 s at 8192 in Python 3.9, 3.11 and 3.13 on one machine (measured on 2026-12-22), and the
     size would be set by the maker of the key; of the 148 roots of the system's store here (Debian ca-certificates
     20250419) the 106 with an RSA key have 2048 or 4096 bits. The answer for each modulus is kept for the next 1024
     moduli (a modulus over 8192 bits and an exponent are never kept: 40 moduli of 4 MB each stayed in memory, 171 MB,
     when the answer was kept for each (n, e)). One call of `path_key_problem` or `admitted_certificates` tests RSA keys
     up to `RSA_WORK` = 8192, a key counting the cube of its bits over 1024, rounded up: 16 keys of 8192 bits, 128 of
     4096, 1024 of 2048, each time it comes; `token_with_admitted_certificates` an eighth of it, since the certificates
     of a token are under no signature and anyone adds some. The RSA key after that is `not_read`. Measured on
     2026-12-22 (Python 3.11): 200 certificates with different keys of 8192 bits, in tokens of 50, 50 and 100, took 288 s
     without this bound; the 200 in one token take 2.6 s with it (198 `not_read`), and in one file 19.4 s (two of the 16
     tested were kept from the token); the file of the 148 roots
     above counts 4488 and takes 12.8 s the first time in a process. A work that gives `path_key_problem` one
     certificate at a time has no bound of its own from this. The point check of an Ed25519 or Ed448 key (0.9.1) takes
     the same work, `EDDSA_WORK`: 1 for Ed25519, 4 for Ed448 (1.4 and 9.3 ms a key in Python 3.11, a unit of `RSA_WORK`
     being about 2.8 ms by the measure above): 1024 Ed25519 or 256 Ed448 keys in the certificates of one token, 8192
     or 2048 in one call of the other two, and the next is `not_read`. Measured on 2026-12-25: 0.9.0 took 10.3 s for
     1000 copies of one Ed448 certificate in one token (268 KiB) and 48.4 s for 4000; 0.9.1 takes 3.2 and 3.1 s.
   A key outside the list on that day is `weak_key`: under ETSI EN 319 102-1 V1.4.1 (2024-06), clause 5.2.8.4.1 (and
   Table 5 of clause 5.1.3), the answer is INDETERMINATE, CRYPTO_CONSTRAINTS_FAILURE_NO_POE, not "not valid"; with a
   proof of existence from before the day the key stopped being reliable the validation passes (NOTE 2 there). A key
   that is not read is `not_read`. An EdDSA key off the subgroup is `eddsa_point` and an RSA key that fails the tests of
   SP 800-89 is `rsa_key` (0.9.0), not valid on any day.
   With openssl. `CHAIN` is at level 2, which refuses RSA under 2048 bits on the path openssl builds (at level 1, up to
   0.7.0, RSA of 1024 bits passed: measured with OpenSSL 3.0.22 on 2026-12-21) but takes secp256k1, of 128 bits of
   security. So a work gives openssl only certificates of keys admitted on `at`: `admitted_certificates(pem, at=)` for
   the files of anchors and of `-untrusted`, `token_with_admitted_certificates(reply, at=)` for the certificates inside
   a token (the field `certificates` of SignedData, RFC 5652 section 5.1, is under no signature: the token's signature
   still holds). Each returns what it kept and the reasons of what it left out. Whatever path openssl then builds is
   made of admitted keys; a certificate of another key off the path changes nothing, and a weak certificate of the name
   of one on the path is not chosen in its place. What openssl then reads is not the token as it came. So a work that gives openssl what was kept also asks
   `token_read_whole(reply, folder, run)` (0.11.2), and takes no token for which it is False. That check runs with `LOOSE` (`-auth_level 1 -propquery ""`, rule 2
   alone), since the keys are already judged: level 2 would refuse RSA of 1900 to 2047 bits, and RSA under 1900 bits
   on a day of a proof before 2019-10-01. A work that checks a certificate with `verify` also calls
   `path_key_problem([leaf], at=)`. When the check on what was kept is refused and something was left out, the work
   runs it again on the files as given with `LOOSE` only when every reason left out is `weak_key` (0.9.0; up to 0.8.0
   every reason was `weak_key` or `not_read`): if that passes, the answer is `weak_key`, else the refusal stands. Any
   other reason left out (`not_read`, `eddsa_point`, `rsa_key`, and a reason a later version adds) is the answer, with
   no second run: a key no proof of existence keeps would become `weak_key`, and openssl reads certificates this reader
   does not (the root forged under an Ed25519 key of small order, its outer length not in the shortest form, passes
   `openssl verify`, OpenSSL 3.0.22, and its key is not read here). What is not read is refused.
   A work that does not filter keeps `CHAIN`. A work that builds the path itself calls `path_key_problem(path, at=)`.
   Nothing here needs `cryptography` (the key is read from the DER of the certificate) or reads a clock.
7. **The time a token states has a width** (0.10.0). `token_time(reply)` reads genTime and accuracy of the TSTInfo in a
   TimeStampResp (RFC 3161 §2.4.2) and gives `TokenTime(gen_time, accuracy, earliest, latest)`, whole microseconds
   since 1970-01-01T00:00:00Z (int, no float); else `TokenTimeRefused`, a `ValueError` whose `reason` is one of
   `TIME_REASONS`: `no_token`, `not_read`, `gen_time`, `accuracy`. It is what the token says, a claim until openssl has
   verified the token. The reply begins with its PKIStatusInfo, a SEQUENCE whose first element is an INTEGER, else
   `not_read`; the value of that status is openssl's to judge.
   - accuracy absent: "not stated". `accuracy`, `earliest` and `latest` are None, never 0: "When the accuracy optional
     field is not present, then the accuracy may be available through other means, e.g., the TSAPolicyId". A work that
     needs a bound then takes it from the policy, or says that there is none.
   - accuracy present: seconds, millis `[0]` 1 to 999, micros `[1]` 1 to 999, in this order, each at most once, each a
     DER INTEGER in its shortest form; "If either seconds, millis or micros is missing, then a value of zero MUST be
     taken for the missing field", so an empty SEQUENCE is an accuracy of 0, stated. Anything else (millis or micros 0
     or over 999, a negative number, another tag) is `accuracy`. The RFC gives seconds no upper bound; here it is under
     2^31 (68 years), as in pq-scitt, and a work sets a smaller one of its own.
   - `earliest` = genTime - accuracy and `latest` = genTime + accuracy, both included ("By adding the accuracy value to
     the GeneralizedTime, an upper limit of the time at which the time-stamp token has been created by the TSA can be
     obtained. In the same way, by subtracting the accuracy [...] a lower limit").
   - genTime is `YYYYMMDDhhmmss[.s...]Z`, a date and time of the calendar from the year 1, without a fraction that ends
     in 0 (DER). A fraction can have any number of digits: digits after the sixth are dropped from `gen_time` and
     `earliest`, and `latest` is one microsecond more, so that the interval always holds the exact one. A second 60 (a
     leap second) is refused as `gen_time`: there is no such instant in this count, and nothing is guessed.
   - The fields of TSTInfo are version 1, policy, messageImprint, serialNumber, genTime, then accuracy, ordering, nonce,
     tsa, extensions, in this order and each at most once; else `not_read`. Their contents, but for genTime and accuracy,
     are not judged here.
   Sources, read on 2026-12-26 on rfc-editor.org: RFC 3161 (August 2001, Proposed Standard, not obsoleted, updated by RFC
   5816; its errata 844, 1879, 2931 and 2932 do not touch genTime or accuracy) and RFC 5816 (April 2010, ESSCertIDv2:
   nothing on either field). `SOURCES.json` pins the status of both.
8. **What a DER reader keeps is bounded** (0.10.0). In every function above, at most `DER_ITEMS` = 65536 elements at one
   level and an object identifier of at most `OID_OCTETS` = 128 octets; over it the bytes are not read, and the answer
   is the one of bytes that are not DER. No element is under 2 octets, so a reply of up to 128 KiB (the 64 KiB of
   `omega-renewal/1` included) never meets the first bound. Measured on 2026-12-26 (Python 3.11,
   `tracemalloc`, `weak_token_signature`): on 0.9.1 a token of 1.0 MiB filled with elements of 2 octets took a peak of 37
   MiB and one of 16 MiB 595 MiB, an identifier of 1.0 MiB 82 MiB, and an identifier of one arc 2.8 s at 128 KiB, a
   time growing with the square of its length; now 8.9 MiB, 84 MiB, 7.0 MiB and under 0.01 s. What is left grows
   with the size of the token, each level read being a copy of its bytes: on tokens of 16 MiB inside the bounds, a peak
   of 5 to 6 times the size in `weak_token_signature`, 7 times in `token_with_admitted_certificates` and 8 times in
   `token_time` (128 MiB, a genTime of 16 MiB). The size of a token is the work's to bound, and at the 64 KiB of
   `omega-renewal/1` the peak is 2.2 MiB with or without this rule.
9. **A token `ts -verify` does not read is checked step by step** (0.11.0). `ts -verify` reads the token as PKCS #7. Measured
   on 2026-12-29 with OpenSSL 3.0.22, it fails on three kinds of good tokens: signed with RSASSA-PSS; with an OCSP response
   among the revocation data (`crls`, RFC 5652 §10.2.1); with a signer named by subjectKeyIdentifier. The first two are in
   the evidence records of EU DSS. `rfc3161.token_check(anchors, env=, timeout=, untrusted=)` gives a function
   `check(token, hash name, imprint, at)`, `token` the ContentInfo alone, that does in this order:
   - the messageImprint is the one asked, else `violated`, `imprint`; a hash name that is not in `OIDS` (`sha1`) is
     `not_read`;
   - `openssl cms -verify -noverify`: the signature. `violated`, `signature`, only when openssl says in its words that it is
     false; a digest or a key the library refuses to compute with is `signature_not_checked`, a signer whose certificate is
     neither in the token nor in `untrusted` is `no_signer`;
   - the signed attributes: contentType is TSTInfo, once; signingCertificate or signingCertificateV2, each at most once,
     names the certificate the signature was checked with (RFC 3161 §2.4.2, RFC 5816), its issuer and serial number too when
     given; the field `tsa`, when there, is one of the names of that certificate, two directory names being compared as
     openssl does (white space and ASCII case do not count);
   - the TSTInfo: rule 7, its members in DER and the first two points of rule 10, else `not_read`;
   - rules 5 and 6 on the day of `at`: the digests of the signature, the keys of signer, path and anchors;
   - `openssl verify -purpose timestampsign -attime at`: the path to one of `anchors`, each certificate valid at `at`, the
     signer's with timeStamping alone and critical; then rule 3. Without a path the word is `key` when a key rule 6
     leaves out is why, `path` when a weak key among `anchors` is of no path of the token (a file of many roots has some);
   - the third point of rule 10, else `signer_attributes`.
   Everything but the two `violated` is `not_established`. `anchors` None: the answer is at best `no_trust_anchor`, and a
   false signature is still `violated`. A certificate of the token, or of `untrusted`, is never an anchor. Revocation is not
   checked. A token of one SignerInfo with signed attributes, in DER, is read; anything else is `not_read`. Chosen, not
   missed: a RSASSA-PSS signature over SHA-2 whose MGF1 is SHA-1 is taken (the digest that is signed is the one of rule 5);
   `timeout` bounds one run of openssl, and nothing bounds the time of a whole record, of up to 64 time-stamps.
10. **Three things of a token that a good signature and a good path do not say** (0.11.0). A work that verifies the signature
   and the path of a token in its own way calls `rfc3161.token_problem(token, signer, anchors, others, stands)`, `token` the
   ContentInfo, and refuses the token when the answer is not None. It is the code of rule 9, not a second one. The answer
   is `not_read`, or the first that is found of the three below. `not_read` is also a TSTInfo whose policy, or the
   identifier of an extension, is not an OBJECT IDENTIFIER in DER, whose serialNumber or nonce is not an INTEGER in its
   shortest form, or whose ordering is not a BOOLEAN of one octet 00 or FF: `cms -verify` takes the TSTInfo as octets, so
   nothing else reads them. `ts -verify` refuses these too (OpenSSL 3.0.22 and 4.1.1), but for an ordering of one octet
   01, which 3.0.22 takes (`test_the_members_of_the_tstinfo_nothing_else_reads`).
   - `gen_time`: genTime has not the form of rule 7. "GeneralizedTime values MUST include seconds" and "The syntax is:
     YYYYMMDDhhmmss[.s...]Z" (RFC 3161 §2.4.2). OpenSSL 3.0.22 takes one without seconds, without `Z` or with an offset
     (`+0100`); 4.1.1 one with an offset.
   - `critical_extension`: an extension of the TSTInfo is marked critical, whichever it is. **A choice made here, not the
     text of an RFC.**
     RFC 3161 takes the form of its extensions from the certificate profile, today RFC 5280, whose §4.2 has a system
     reject a CERTIFICATE with a critical extension it does not recognize; of a token, RFC 3161 §2.4.2 says that requesters
     "are not mandated to understand the semantics of any extension". `ts -verify` takes such a token.
     For the time-stamps of its profile ETSI EN 319 422 V1.1.1 (2016-03) says the same to the server: "no extension shall be
     marked as critical" (§5.2.2), and "The extension qcStatements shall not be marked as critical" (§9.1).
     **`critical` written out as FALSE is taken,** though DER leaves a default value out: tokens of real authorities have it
     (7 of the 31 measured below). Anything else in its place (a BOOLEAN that is not one octet 00 or FF, another type, the
     member twice) is not an Extension, and the answer is `not_read`.
   - `named_certificate`: signingCertificate or signingCertificateV2, each at most once and one at least, does not name the
     signer first, or the certificates named after it do not agree with the path. When an attribute names more than the
     signer, a valid path has to exist for which both hold:
     1. **every issuer that is not an anchor is named.** RFC 5035 §3 (§5 for version 1): "If more than one certificate is
        present, subsequent certificates limit the set of certificates that are used during validation"; with the signer
        alone "there are no restrictions". The sentence has no MUST, and does not say whether the anchor is one of those
        used: that the anchor may be left out is a reading made here. `ts -verify` does not ask this (3.0.22): it takes a
        token that names some issuers and not all. The function `_limited` is the only place of this half.
     2. **every certificate named is on that path,** the anchor included. This is NOT in the RFC: it is a rule chosen here,
        what erratum 6566 of RFC 5035 proposes (held for document update, so not in force) and what `ts -verify` does
        (3.0.22: "ess cert id not found"). An attribute certificate, which the RFC lets a token name, is on no path, and is
        refused. **At most 8 identifiers after the signer's in one attribute** (`MAX_NAMED`), a repeated one counted each
        time: a limit chosen here, not of the RFC, and more are refused also when each names a certificate of the path.
     The path is looked for among the certificates the token names, and may end in any of the anchors: an anchor may also be
     in the middle of it.
     **A name above the anchor**, when the anchor is not the top of its authority (an intermediate, the signer itself). That
     certificate is not used for trust, and its name agrees only when it is proven to be of the same chain: a path from the
     signer that goes through an anchor and ends in the named certificate has to be valid by the caller's own check (each
     certificate signed by the next one, validity, purpose, admitted keys), and has to need every certificate the token
     names. The same subject is not enough, nor is being in the token. When the certificate is neither in the token nor
     given by the caller (`others`, `anchors`) nothing can be proven of it, and the token is refused: the 11 tokens below
     that name more than the signer carry every certificate they name. The named certificate may be an anchor itself. **An anchor, or another
     certificate, that is not named and has the subject of one that is** (a cross-certificate, a root made again with the same
     key) is not used: it would be another way up, and would hide that the named one is on none.
     **Valid tokens this rule refuses**, known and left so. Two kinds are known. A token with nine identifiers or more after
     the signer's: the limit bounds the paths to try. A token that names a cross-certificate or a root when the anchor the
     caller gave is the other of the two, with the same subject and key: to take it is to use a certificate that is
     not named in the place of the one that is. The caller who gives the named one as an anchor has it taken.
     `ts -verify` builds one path without looking at the names and then compares, so with two certificates of one issuer it
     can refuse, by their order, a token this rule takes.
   `signer`, `anchors` and `others` are certificates in DER, `others` those a path may go through, and
   `stands(tops, below)` answers whether a valid path ends in one of `tops` going through `below` alone, both parts of what
   was given; it is asked only when the token names more than its signer.
   Measured on 2026-12-30 on the tokens of the evidence records of EU DSS that `tests/test_dss_records.py` reads (73, of
   which 31 different; `test_rule_10_on_each_time_stamp`, with the files in the folder `NUCLEO_DSS` names): none is refused
   by the first two points; 17 have an extension in the TSTInfo, always qcStatements, never critical, and 7 of the 17 write
   FALSE; 11 name more than the signer. With their own certificates as anchors 4 of the 11 are `verified`; the other 7 have
   no valid path there, so the names are not reached. The first half of the last point is tried on tokens made for it alone.
   Sources, read on 2026-12-29 on rfc-editor.org: RFC 3161 (updated by RFC 5816), RFC 5035 (updates RFC 2634; not updated)
   and RFC 5280; none is obsoleted. `SOURCES.json` pins the status of RFC 3161, 5816 and 5035.

## Evidence records (rule of version 0.11.0)

An evidence record proves that data existed at a time, and goes on proving it when the algorithms and the certificates of
the first time-stamp are no longer good. `nucleo/evidence_record.py` reads, verifies and makes the `EvidenceRecord` of RFC
4998 in DER, the format ETSI TS 119 511 V1.2.1 (2025-10), OVR-9.2-03, asks of preservation evidence that is an evidence
record (RFC 4998 or RFC 6283; the XML of RFC 6283 is not read here). Sources, read on 2026-12-29: RFC 4998 (Evidence Record
Syntax, Proposed Standard, August 2007, not obsoleted or updated) and its one erratum, 7411 (Technical, Reported).

`verify_record(der, objects, check_token, now)` answers with one of three outcomes:

- `violated`: something is proven wrong, in the record or between the record and the data. The reasons are `VIOLATIONS`.
- `not_established`: nothing is proven wrong, and something is not proven. The reasons are `MISSING`.
- `verified`: every step below was made, and holds.

**A violation is never hidden by a proof that is missing**: both lists are always given, and one violation makes the
outcome. **A missing proof is never an acceptance.**

`objects` is one function for each data object, from a hash name of `hashlib` to its digest or None, so that a work can give
the data (`digest_of_bytes`) or the digests it has. `check_token(token, hash name, imprint, at)` checks a time-stamp, as rule
9 of "A check by openssl" does. `now` is the time of the verification; no clock is read here.

1. **The structure is closed.** DER; the fields of RFC 4998 §3.1, §4.1 and §5.1 with their tags, in their order, each at most
   once; no list is empty; the parameters of a hash are absent or NULL; a hash in a tree has the length of its algorithm.
   Bytes that are DER and something else are `shape`, `algorithm` or `hash_tree`, a violation. What this module does not read
   is `not_established`: not DER (`not_der`: the RFC asks DER of the chains it hashes and says nothing of the record),
   another `version`, more than 16 MiB (`size`), more than 64 Archive Timestamps, 64 lists in a tree or `DER_ITEMS` elements
   at one level (`too_many`).
2. **The hashes** (§4.3, §5.3).
   - The root: the first list sorted and hashed, the result added to the next list, and so on, is the imprint of the
     time-stamp (`root`). A first list of one hash stands for itself and is not hashed again: the RFC says so of a group of
     one document (§4.2), and the records of other tools read here have it so. A list stored out of order is put in order
     (§4.3 step 3) and said (`list_order`).
   - The first Archive Timestamp of the record covers each data object (`object`).
   - One that follows in the same chain covers the hash of the time-stamp before it, the whole ContentInfo
     (`time_stamp_renewal`), with the hash of its chain (`chain_hash`).
   - The first of a later chain covers, for each object, H(H(data) + H(every earlier chain, as an
     ArchiveTimeStampSequence in DER)) (`hash_tree_renewal`): the two joined as they are, §5.2 step 4, or in binary order,
     as erratum 7411 has it. The second is said (`renewal_sorted`).
   - digestAlgorithm, when there, is the one of the imprint (`imprint_algorithm`).
3. **The times** (§5.3). Each time-stamp is checked at the time of the one that follows it, the last at `now`, and once more
   at its own time, which openssl does not compare with its certificates (`token_at_gen_time`). A time counts for the one
   before only when its own time-stamp is verified, is not after `now` (`future`), and covers the one before; else the one
   before is checked at `now`. Times never go down (`order`, §5.1).
4. **The algorithms.** `HASHES`: SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 and SHA3-512. SHA-1, MD5, MD4 and MD2
   prove nothing on any day (`hash_weak`); any other is `hash_unknown`. The hash of a chain is still allowed at the time of
   the first time-stamp of the next, the last one's at `now` (`hash_day`; the days of `registry.KEY_SIZES`).
5. **What decides nothing is said** in `remarks`: a `digestAlgorithms` that is not the set of the hashes used (it is under no
   signature, and no step of §4.3 or §5.3 reads it), cryptoInfos, encryptionInfo and attributes, by their identifier. They
   are never trust. `other_hashes` counts the hashes of the first list that are of none of `objects`: the rest of the group,
   or of the tree (§4.3, last paragraph).

`next_imprint(der, objects, hash_name)` gives the imprint to have time-stamped, `append_stamp(..., token)` the record with
that time-stamp: `der` None for a new record over a group of objects; no hash name for a Timestamp Renewal, which needs no
data; a hash name for a Hash-Tree Renewal. A new time-stamp uses one of `NEW_HASHES`, SHA-224 left out.

What it does not say. A record cut before its last renewal is the record as it was before: nothing in the format tells that a
later one existed. Leaves and nodes of a tree are hashed alike (RFC 4998 has no separation): a value of 2n octets made of two
hashes of a tree is itself "covered", as in every tool. A record tells when data existed, not who made them.

Measured on 2026-12-29 (Python 3.11, OpenSSL 3.0.22) on the 28 records in DER that EU DSS keeps as test files, at its commit
83af6c8 (LGPL-2.1: not in this repository; `tests/test_dss_records.py` downloads them and names the outcome of each). All 28
are read as DER, one of them is not an EvidenceRecord and is so in its name; the hashes hold in 22, and are
refused in the other 5, 4 of them invalid by their name; the fifth covers its data with CR LF and the file kept there has
LF. With the certificates of each record as anchors, which is a test of the code and no trust, 15
are `verified`; in the other 7 a time-stamp has no path at the time it is checked at.

## Sources that move (rule of version 0.3.0)

`fonti.py check SOURCES.json` asks, once, where each source a work has pinned stands today, and says which have moved.
It changes nothing: a pin is updated by hand, with its tests, after review. A work runs it every week in its CI
(`sources-drift`), so that a new release, commit, draft revision or file is seen without anyone looking.

The file is JSON (read as strict JSON, above), an object with exactly the members `format` (`"omega-sources/1"`) and
`sources`, a list of 1 to 200 objects with exactly the members `id`, `kind`, `ref`, `pinned` and `why`, each a string of
1 to 300 characters without control characters and without spaces at its ends. `id` is unique, `[a-z0-9][a-z0-9._-]{0,63}`. `why` says what the work
takes from the source. Anything else is refused before any request (exit 3), with the reason.

| `kind` | `ref` | `pinned` | value read today |
|---|---|---|---|
| `github-release` | `owner/repo` | a tag (no spaces) | `tag_name` of the latest release (`api.github.com/repos/<ref>/releases/latest`) |
| `github-commit` | `owner/repo@branch` or `owner/repo@branch:path` | a 40-hex commit | the newest commit of the branch that touches `path` (or any) |
| `ietf-draft` | `draft-…` | `"<rev> <state>"`, as `"07 Active"` | `rev` and `state` of `datatracker.ietf.org/doc/<ref>/doc.json` |
| `pypi` | a project name | a version (`[A-Za-z0-9.+!_-]`) | `info.version` of `pypi.org/pypi/<ref>/json` |
| `url-sha256` | an `https://` URL | a 64-hex SHA-256 | the SHA-256 of the body (at most 64 MiB) |

Requests go over HTTPS only (a redirect to another scheme is a failure), with a timeout of 30 seconds on the connection
and on each read; `GITHUB_TOKEN`, when set, is sent to `api.github.com` only, and dropped at a redirect to another host.
An answer that is not HTTP, too large or of another form makes the source unreachable. Output: one line per source,
`SAME <id> <pinned>`, `MOVED <id> <pinned> -> <today> (<why>)` or `UNREACHABLE <id> <reason>`. Exit 0 every source is
where it was pinned; 1 at least one moved; 2 none moved and at least one could not be read; 3 the file is refused (not a
regular file, larger than 1 MiB, not UTF-8 or outside the format) or the command is not `fonti.py check FILE`.

A work runs it every week with `.github/workflows/sources-drift.yml`: it checks out this repository at a pinned commit
and runs `python3 .nucleo/fonti.py check SOURCES.json`; that commit is itself one of the sources (`github-commit` of
`fonti.py` on `main`), so a newer `fonti.py` shows up as a moved source too. This repository runs its own `fonti.py`.

## Copy and check

```
python3 nucleo_sync.py copy <repo> <pkg>/_nucleo    # from a clean checkout of this repository
python3 nucleo_sync.py check <repo>                 # 0 identical, 1 modified/stale/none (reason named), 2 usage
```

`check` looks for copies in every folder under `<repo>` but hidden ones (`.git`, `.venv`), `__pycache__` and
`node_modules`; a folder it cannot list, or a linked folder with a manifest in it, is a refusal. The commit it prints is
the one the manifest names: what it compares is the files. `copy` never writes through a link.

The vendored folder holds the fifteen modules (sixteen files with `__init__.py`), LICENSE, NOTICE and `NUCLEO_MANIFEST.json`. The work marks it
`<pkg>/_nucleo/** -text` in `.gitattributes`, so that every system checks out the bytes the manifest names.

## Tests

```
python3 -m unittest discover -s tests -v
```

`tests/test_vectors_rfc8785.py` runs when `NUCLEO_RFC8785` names the official `rfc8785.txt` (the CI downloads it and
checks its sha256); its vectors are not kept here (DIFFERENZE.md, section «Vettori di RFC 8785»).
`tests/test_dss_records.py` runs when `NUCLEO_DSS` names the folder its `fetch` wrote (the CI does it on Linux).

`python3 tools/check_programs.py <folder>` finds a program started by its name (CWE-426/427) in the forms ruff S607 does not
look at and that its docstring lists (also through an alias of `subprocess` or `os`; not a name an f-string takes
from a field, nor a relative path); the CI runs it on the core, and a work can run it from a clone of this repository on its own code.

## Ed25519 keys and R (rule of version 0.7.0)

RFC 8032 lets a verifier use the cofactorless or the cofactored equation, and libraries differ outside the subgroup of
order L. With the identity as public key, R = identity and S = 0 is a valid signature on every message, and OpenSSL
through `cryptography` accepts it (`tests/test_ed25519_order.py`, `WhyTheRulesExist`, three messages). Before the
library's equation a work calls `strict_problem(pub, sig)`; it answers None or, in this order:

1. `key_not_decodable`: the key is not 32 octets, or RFC 8032 5.1.3 does not decode it (y >= p; x = 0 with the sign
   bit set; no square root);
2. `small_order_key`: [8]A is the neutral point (the eight points of order 1, 2, 4 and 8);
3. `mixed_order_key`: [L]A is not the neutral point (a key plus a point of small order);
4. `r_not_decodable` or `small_order_r`: the same for R, the first 32 of the 64 octets of the signature. An R of mixed
   order needs no rule where the library uses the cofactorless equation: with A in the subgroup it refuses that R.
   A library on the cofactored equation accepts it.

The eight points of small order found from the curve are, octet for octet, the list omega-evidence refused by a fixed
table (test). One scalar multiplication by L per distinct key (`key_cache`), three doublings per R; not constant time,
for public values only. The code is cryptovalid-opencore's `ed25519_order.py` (0.21.0) as pq-scitt carries it, with
one change: a key that is not bytes or bytearray is `key_not_decodable` before the cache is read.

## Ed448 keys (rule of version 0.9.0)

RFC 8032 5.2.7 lets a verifier check [4][S]B = [4]R + [4][k]A'. Under the key (1, 0), a point of order 4, OpenSSL
3.0.22 through `cryptography` 50.0.1 takes R = (1, 0), S = 0 on every message, and so does `openssl verify` for a
certificate "signed" so under a root of that key (`tests/test_ed448_order.py`, `WhyTheRuleExists`; the same for
(-1, 0); the neutral point (0, 1) and (0, -1) are refused by that OpenSSL; measured on 2026-12-22). `key_problem(pub)`
answers None or, in this order:

1. `key_not_decodable`: the key is not 57 octets (bytes or bytearray), or RFC 8032 5.2.3 does not decode it (y >= p,
   which a bit of 448 to 454 set makes; x = 0 with the sign bit set; no square root);
2. `small_order_key`: [4]A is the neutral point (the four points of order 1, 2 and 4);
3. `mixed_order_key`: [L]A is not the neutral point (a key plus a point of small order).

Written from RFC 8032 5.2 (constants, decoding, the addition of 5.2.4, complete on this curve); no work had an Ed448
check to copy (census of 2026-12-22). The four points of small order are found from the curve in the test, the base
point and the eight public keys of the nine test vectors of RFC 8032 7.4 are taken, and so are keys made by `cryptography`.
One scalar multiplication by L per key (about 0.01 s on one machine); not constant time, for public values only. There
is no rule for R here: in the author's works Ed448 is named only to be refused (census of 2026-12-22), and with
the key checked one without the private key does not make a small-order R verify (measured, rule 6).

## Reading a file a caller names (0.7.0)

`read_regular(path, limit)` opens without blocking and reads the type from the open descriptor: a FIFO (whose open
without a writer waited for ever), a device or a folder is `ReadRefused` at once (O_NOCTTY: a terminal does not become
the caller's controlling terminal; a symbolic link is followed). `limit` is an int >= 0 (TypeError, ValueError before
the open). It asks `read()` for at most one byte past the smaller of `limit` and the size, and refuses a file that is
over `limit`, that gave more or fewer bytes than its size, or whose size or modification time differs after the read.
The bytes are read twice, and a file whose two readings differ is refused: a rewrite in place that keeps the size and
falls in the same tick of the file system's clock moves neither size nor time. Two readings that agree are not a lock;
a caller whose writers may run at the same time takes a lock they honour.

Where each function comes from and what changed: DIFFERENZE.md.

## 0.11.2 (dated 2027-01-01, the day of its last changes; released when the tag `v0.11.2` has its GitHub release)

- `nucleo/arguments.py`, new: a private key given as an argument by mistake. Rule "A private key on the command line".
- `openssl.token_read_whole(reply, folder, run)`, new: whether openssl reads a token with every certificate it came with,
  for a work that gives it the output of `token_with_admitted_certificates`. Rule 6 of "A check by openssl".
  No answer of an earlier function changes.

## 0.11.1 (dated 2026-12-31, the day of its last changes; released when the tag `v0.11.1` has its GitHub release)

- `json_loads_strict`: a number with a digit that is not 0-9, and an escape `\u` that four hexadecimal digits do not
  follow, are `not_json` on every Python. Without the C module of json, up to Python 3.11 (PyPy 3.10 is one), `{"a": 1６}`
  was read as 16 and `"\u+041"` as `"A"`. With the C module no answer changes. Rule "Strict JSON".

## 0.11.0 (dated 2026-12-30, the day of its last changes; released when the tag `v0.11.0` has its GitHub release)

- `nucleo/evidence_record.py`: an EvidenceRecord of RFC 4998 in DER, read, verified, made and renewed. Rule "Evidence
  records".
- `nucleo/rfc3161.py`, `token_check`: a RFC 3161 token checked step by step, also when `ts -verify` does not read it. Rule 9
  of "A check by openssl".
- `openssl.token_imprint(reply)`: the messageImprint of a token. No answer of an earlier function changes.
- `rfc3161.token_problem(token, signer, anchors, others, stands)`: rule 10 of "A check by openssl", for a work with its own
  check of the signature and of the path: a genTime out of form, a critical extension, certificates
  named by the token that do not agree with its path.
- Before the release, after review (commit 9a77fd5 was not tagged): `token_check` answered `verified` for a token whose
  signingCertificate names, after the signer's, a certificate that is on no path, where `ts -verify` refuses it ("ess
  cert id not found"); for a genTime without seconds on OpenSSL 4.1.1; for a critical extension; for a policy, a
  serialNumber, an ordering, a nonce or the identifier of an extension that is not DER, which `ts -verify` refuses. A
  record of another version with other fields was `shape`, a violation, and is `version`, not established.

## 0.10.0 (dated 2026-12-26, the day of its last changes; released when the tag `v0.10.0` has its GitHub release)

- `openssl.rsa_key_problem(n, e, at=)`: rule 6 of "A check by openssl" for an RSA key that is not in a certificate. A
  work that verifies RS256 under a JWK or a PEM key had no way to it: under a prime modulus anyone signs.
- The message of a `weak_key` for the exponent names the exponent. No reason changes, so no verdict of a work does; a
  work that shows the message of `path_key_problem` to its user shows the new words for such a key.
- `openssl.token_time(reply)`: genTime and accuracy of a RFC 3161 token as exact whole microseconds, and the interval
  between them; accuracy not stated is None, not zero (rule 7).
- Security: rule 8. The memory and the time a DER reader takes on a large hostile token have a bound.
  Details: CHANGELOG.md.

## 0.9.1 (dated 2026-12-25, the day of its last changes; released when the tag `v0.9.1` has its GitHub release)

- Security: rule 6 of "A check by openssl". The point check of an Ed25519 or Ed448 key, new in 0.9.0, took no work, so
  a token whose unsigned certificates repeat one EdDSA key held a verifier for as long as its size allowed (48.4 s for
  4000 copies of one Ed448 certificate, 1.0 MiB). It now takes `RSA_WORK` as RSA keys do (`EDDSA_WORK`). Each work
  that copies 0.9.0 copies 0.9.1. Details: CHANGELOG.md.
- Security: rule 4 of "A check by openssl". A file of certificates whose lines BEGIN have no END after them took a time
  growing with the square of their number (35 s for 16000 lines, 438 KiB); it is answered at once, with the same answer.
- Security: `bell_beacon`. The RSA key a chain record carries, verified before the pin, had no bound of size (27 s for a
  record of 1.3 MiB); a key of more than 8192 bits is `key`.

## 0.9.0 (dated 2026-12-22, the day of its last changes; released when the tag `v0.9.0` has its GitHub release)

- Security: rule 6 of "A check by openssl". An Ed25519 or Ed448 key of a path (the root or anchor included, and the
  issuer of a CRL) that is not a point of the subgroup of order L is `eddsa_point`; up to 0.8.0 it was admitted, and
  with a root of key 01||0^31 (Ed25519) or (1, 0) (Ed448) anyone made a certificate or a CRL that openssl and
  `cryptography` take. New module `nucleo/ed448_order.py`. An RSA key of a path that fails the plausibility tests of
  NIST SP 800-89 5.3.3 (a prime modulus, a power, a factor under 752, an even n or e) or has e = 1 is `rsa_key`; 0.8.0
  admitted it at an admitted size (else, and for e = 1 or an even e, it was `weak_key`), and with a root whose modulus is a prime anyone made a
  certificate openssl takes. A work runs the second check with `LOOSE` only when every reason left out is `weak_key`.
  Each work that checks a chain copies 0.9.0. Details: CHANGELOG.md.

## 0.8.0 (dated 2026-12-21, the day of its last changes; released when the tag `v0.8.0` has its GitHub release)

- Security: rule 6 of "A check by openssl". `CHAIN` is at level 2, and every key of a path is admitted; up to 0.7.0,
  since 0.3.0, `CHAIN` took a path with an RSA key of 1024 bits, and openssl takes one on secp256k1 at every level that takes P-256 (up to 3).
  Each work that checks a chain copies 0.8.0 and gives openssl the certificates `admitted_certificates` and
  `token_with_admitted_certificates` keep. Details: CHANGELOG.md.
- Security: rule 5 of "A check by openssl", SHA-224 as the digest of a token's
  signature is admitted before 2029-01-01, SHA-512/224 and SHA3-224 on no day; SHA-224's day is the day of EU DSS 6.5.2 (whose default policy only warns from it) and of
  ETSI TS 119 312 V2.1.1; `weak_token_signature` takes
  the day `at`, required. Each work that copies 0.8.0 passes it. Details: CHANGELOG.md.
- `nucleo/ed25519_order.py`: with PyNaCl 1.6.2 or later installed, `key_problem` is faster. Details: CHANGELOG.md.

## 0.7.0 (dated 2026-12-20, the day of its last changes; released when the tag `v0.7.0` has its GitHub release)

- `nucleo/ed25519_order.py`, the rule "Ed25519 keys and R": one check of keys and R for every work, in place of the
  lists each of them kept. `nucleo/files.py`: `read_regular`, the rule "Reading a file a caller names". Details:
  CHANGELOG.md.

## 0.6.0 (dated 2026-12-20, the day of its last changes; released when the tag `v0.6.0` has its GitHub release)

- `nucleo/bell_beacon.py`, the rule "A Twine beacon": the records of a Twine beacon (CURBy) checked offline, and what
  a document that names a pulse can claim. Details: CHANGELOG.md.
- `nucleo/registry.py`, the rule "Algorithms and sources of time": closed, versioned lists (`omega-registry/1`) with
  the years of NIST IR 8547 (October 2026); `nucleo/longterm.py`, the rule "A window of time and its renewal"
  (`omega-renewal/1`): a lower and an upper bound in time, and the renewal of the upper one after RFC 4998.

## 0.5.0 (dated 2026-12-17; its last changes, to a test, the CI and the CHANGELOG, are of 2026-12-18, the day of the tag `v0.5.0` and of its GitHub release)

- Security: `weak_token_signature(reply)`, rule 5 of "A check by openssl". `CHAIN` refuses a certificate signed with MD5
  or SHA-1, not a token whose own signature is made over SHA-1: such a token passed `ts -verify` with it. Each work
  that calls `ts -verify` calls this first. Details: CHANGELOG.md.

## 0.4.0 (dated 2026-12-13, the day of its last changes; released when the tag `v0.4.0` has its GitHub release)

- `nucleo/isolation.py`, the CHSH test of isolation: do two programs, or two parties, pass information while they
  answer? Details: CHANGELOG.md.

## 0.3.0 (dated 2026-12-12, the day of its last changes; released when the tag `v0.3.0` has its GitHub release)

- `nucleo/openssl.py` and `nucleo/mldsa.py`: the rule "A check by openssl" and the test that ML-DSA is there, written once
  where each work had its own copy; `fonti.py`, the weekly check of the sources a work has pinned. Details: CHANGELOG.md.

## 0.2.0 (7 December 2026)

- `json_loads_strict`: the rule "Strict JSON" above, for every read of data from outside; `nucleo_sync.py` reads the
  manifest with it (a too-deep manifest is now `manifest_unreadable:too_deep`). Details and measures: CHANGELOG.md.

## 0.1.1 (29 November 2026)

- `run_program`: on a timeout, `subprocess.TimeoutExpired` names the program alone (`cmd` is `[program]`); in 0.1.0
  its message repeated every argument, a password or a token given to the program included. What the child wrote is
  in `output` and `stderr`, not in the `repr`. On POSIX an argument or a variable the system cannot encode (a lone
  surrogate) is a `ValueError` that does not repeat it.
- `json_loads_bounded`: bytes not in their encoding are a `UnicodeDecodeError` holding the bytes refused alone; in
  0.1.0 its `repr` showed the whole text read (a key file, a token).
- `tests/test_secrets.py`: a canary in every input that can hold a secret, searched in every output (5 of its 13 tests
  fail on 0.1.0). Each work that copies the core takes the change with `nucleo_sync.py copy`.
