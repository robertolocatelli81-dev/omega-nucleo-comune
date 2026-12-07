# Changelog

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
