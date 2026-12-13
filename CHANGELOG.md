# Changelog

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
