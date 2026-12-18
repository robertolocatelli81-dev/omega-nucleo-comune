# omega-nucleo-comune

The common core of Roberto Locatelli's works. The works stay separate; the core lives here and `nucleo_sync.py`
copies it into each of them (vendoring), with a manifest of sha256 digests: every work stays installable alone, with
no new dependency, and its CI tells a copy that was changed or left behind.

Version 0.6.0 (in preparation). Standard library only, Python >= 3.9, Linux, macOS and Windows. Licence Apache-2.0 (LICENSE, NOTICE).

| Module | Functions |
|---|---|
| `nucleo/programs.py` | `which_absolute(name)`: a program of an absolute PATH folder (on Windows one that names its drive), never the current folder; `run_program(argv, env=, timeout=)`: no shell (on Windows a `.bat` or `.cmd` file is refused: the system would run it through `cmd.exe`), the environment given and nothing else, stdin empty |
| `nucleo/files.py` | `create_exclusive`, `create_private`, `private_tmpdir`: a random name, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, at most 64 tries and only on a name already taken; on Windows the access list of the owner alone, and a name the system reserves is refused |
| `nucleo/jsonio.py` | `json_loads_strict(s, max_depth=512)`: the loader for data from outside, under the rule "Strict JSON" below; `json_loads_bounded(s, max_depth=512)`: nesting refused by a linear scan before the parser, the same bound on every Python, every encoding json.loads reads and wherever the caller stands in its stack (no other rule: duplicates, NaN, a BOM in bytes pass as in json.loads) |
| `nucleo/openssl.py` | `run_openssl(args, env=, timeout=)`: openssl's answer, or `NotRun`; `anchors_above(...)`; `CHAIN`: the options of a chain check; `weak_token_signature(reply)`, `SIGNER_DIGESTS` (0.5.0). Rule "A check by openssl" below |
| `nucleo/mldsa.py` | `mldsa_private_class(level)`: the private key class of `cryptography` for ML-DSA-44, -65 or -87 when the ALGORITHM is there, else None: the module `mldsa` can be there without it (the Linux wheel of 47.0.0) |
| `nucleo/isolation.py` | `run_isolation_test(argv_a, argv_b, env=, rounds=2000, wrapper_a=, wrapper_b=)`, `play(ask_a, ask_b)`, `chsh_statistic(records)`: do two parties pass information while they answer? Rule "Isolation by CHSH" below |
| `nucleo/bell_beacon.py` | `verify_strand(text, pinned=)`, `verify_tixel(text, strand)`, `verify_run(strand, texts)`, `not_before(...)`, `CURBY_CHAINS` (0.6.0): offline check of the records of a Twine beacon such as CURBy. Rule "A Twine beacon" below |
| `nucleo/canonical.py` | `canonical_json_sorted_ascii` (the form of the current formats, NaN refused) and `canonical_json_jcs` (RFC 8785) |

## A Twine beacon (rule of version 0.6.0)

`nucleo/bell_beacon.py` checks, offline, records of a beacon that publishes in Twine 1.0, the format of the CU
Randomness Beacon (CURBy, University of Colorado Boulder and NIST, https://random.colorado.edu): a chain record
(strand) and its pulses (tixels), each as the JSON text the beacon's HTTP API serves (`{"cid": ..., "data": {"content":
..., "signature": ...}}`, DAG-JSON). The network is only for saving them; the check reads saved files.

What is checked: the CID is the SHA3-512 (or another hash of `HASHES`) of the DAG-CBOR bytes of `data`; the signature is
a compact JWS (RFC 7515 §3.1) whose header is `{"alg":"RS256"}` and nothing else, whose payload is the multihash of the
DAG-CBOR bytes of `content`, signed with RSASSA-PKCS1-v1_5 SHA-256 (RFC 8017 §8.2.2, the whole encoded block compared)
by the key of the chain record, RSA of 2048 bits or more, exponent 65537; a pulse names its chain; a run of pulses goes
index by index with `links[0]` = the CID of the pulse before. `pinned`, a chain CID, binds the key: the CID of a chain
record is a hash of its content, key included. `CURBY_CHAINS` holds the CIDs of CURBy's chains read on 2026-12-18.

What it gives: a document that names the CID of a pulse was written after that pulse existed (a hash cannot be known
before its data; Twine documentation, "Time Ordering"): `not_before` returns the chain, the index, the CID and the
timestamp the beacon wrote, signed by the beacon and not proven by the check.

What it does not check: the Bell test behind a round of CURBy-Q (the payload is read as opaque data), whether the beacon
still runs, the keys' custody. Read on 2026-12-18: the chains CURBy-Q (device-independent randomness from the Bell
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
`links` is allowed (the skip list of CURBy-Q has it, pulse 84000). Integers outside [-2^64, 2^64-1] and floats that
are not finite are refused before any hash.

Sources, read on 2026-12-18: twine-protocol/documentation commit 1fe6af5 (GPL-3.0; read, not copied),
twine-protocol/twine-rs commit 648c132 (MIT; twine_lib v1 schemas, crypto/jws.rs, crypto/hash.rs; read, not copied),
the records of the live API. Terms: the NIST release of 2025-06-11 (updated 2025-06-23) calls CURBy "a free public
service" "for anyone to use"; no licence on the records was found on the beacon's site or in its repositories: the
tests here make their own records with their own key, and the records of CURBy are read from a folder outside the
repository (`NUCLEO_TWINE_VECTORS`), checked against the sha256 of the files read on 2026-12-18.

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
| not JSON text (grammar of RFC 8259; control characters in strings included) | `not_json` | RFC 8259 §2-§7 |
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
2. **No link signed with MD5 or SHA-1.** `CHAIN` is `-auth_level 1 -propquery ""`, for `openssl verify` and `openssl ts -verify`:
   OpenSSL 1.1.1 accepts SHA-1 at level 1 (measured with 1.1.1w), does not know the second option, and is so `NotRun`. The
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
5. **No token signed over MD5 or SHA-1** (0.5.0). `CHAIN` looks at the certificates, not at the token's own signature: a
   token of `openssl ts -reply` with `signer_digest = sha1` passes `ts -verify` with it (measured with OpenSSL 3.0.22 on
   2026-12-17). Before `ts -verify` the work calls `weak_token_signature(reply)`; a reason refuses the token. It reads every
   SignerInfo (RFC 5652 §5.3) as DER: a digestAlgorithm that is not SHA-2 or SHA-3 (`SIGNER_DIGESTS`, a closed list of ten
   identifiers) is a reason, and so is one it cannot read. MD2, MD4, MD5 and SHA-1 are named; anything else is named by
   its identifier, because openssl reads sha1WithRSAEncryption written there as SHA-1 and md5WithRSAEncryption as MD5
   and verifies the token (measured with OpenSSL 3.0.22 on 2026-12-17).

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

The vendored folder holds the nine modules, LICENSE, NOTICE and `NUCLEO_MANIFEST.json`. The work marks it
`<pkg>/_nucleo/** -text` in `.gitattributes`, so that every system checks out the bytes the manifest names.

## Tests

```
python3 -m unittest discover -s tests -v
```

`tests/test_vectors_rfc8785.py` runs when `NUCLEO_RFC8785` names the official `rfc8785.txt` (the CI downloads it and
checks its sha256); its vectors are not kept here (DIFFERENZE.md, section «Vettori di RFC 8785»).

Where each function comes from and what changed: DIFFERENZE.md.

## 0.6.0 (in preparation)

- `nucleo/bell_beacon.py`, the rule "A Twine beacon": the records of a Twine beacon (CURBy) checked offline, and what
  a document that names a pulse can claim. Details: CHANGELOG.md.

## 0.5.0 (dated 2026-12-17, the day of its last changes; released when the tag `v0.5.0` has its GitHub release)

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
