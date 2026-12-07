# omega-nucleo-comune

The common core of Roberto Locatelli's works. The works stay separate; the core lives here and `nucleo_sync.py`
copies it into each of them (vendoring), with a manifest of sha256 digests: every work stays installable alone, with
no new dependency, and its CI tells a copy that was changed or left behind.

Version 0.2.0. Standard library only, Python >= 3.9, Linux, macOS and Windows. Licence Apache-2.0 (LICENSE, NOTICE).

| Module | Functions |
|---|---|
| `nucleo/programs.py` | `which_absolute(name)`: a program of an absolute PATH folder (on Windows one that names its drive), never the current folder; `run_program(argv, env=, timeout=)`: no shell (on Windows a `.bat` or `.cmd` file is refused: the system would run it through `cmd.exe`), the environment given and nothing else, stdin empty |
| `nucleo/files.py` | `create_exclusive`, `create_private`, `private_tmpdir`: a random name, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, at most 64 tries and only on a name already taken; on Windows the access list of the owner alone, and a name the system reserves is refused |
| `nucleo/jsonio.py` | `json_loads_strict(s, max_depth=512)`: the loader for data from outside, under the rule "Strict JSON" below; `json_loads_bounded(s, max_depth=512)`: nesting refused by a linear scan before the parser, the same bound on every Python, every encoding json.loads reads and wherever the caller stands in its stack (no other rule: duplicates, NaN, a BOM in bytes pass as in json.loads) |
| `nucleo/canonical.py` | `canonical_json_sorted_ascii` (the form of the current formats, NaN refused) and `canonical_json_jcs` (RFC 8785) |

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

## Copy and check

```
python3 nucleo_sync.py copy <repo> <pkg>/_nucleo    # from a clean checkout of this repository
python3 nucleo_sync.py check <repo>                 # 0 identical, 1 modified/stale/none (reason named), 2 usage
```

`check` looks for copies in every folder under `<repo>` but hidden ones (`.git`, `.venv`), `__pycache__` and
`node_modules`; a folder it cannot list, or a linked folder with a manifest in it, is a refusal. The commit it prints is
the one the manifest names: what it compares is the files. `copy` never writes through a link.

The vendored folder holds the five modules, LICENSE, NOTICE and `NUCLEO_MANIFEST.json`. The work marks it
`<pkg>/_nucleo/** -text` in `.gitattributes`, so that every system checks out the bytes the manifest names.

## Tests

```
python3 -m unittest discover -s tests -v
```

`tests/test_vectors_rfc8785.py` runs when `NUCLEO_RFC8785` names the official `rfc8785.txt` (the CI downloads it and
checks its sha256); its vectors are not kept here (DIFFERENZE.md, section «Vettori di RFC 8785»).

Where each function comes from and what changed: DIFFERENZE.md.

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
