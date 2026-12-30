# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""json_loads_strict: the rule "Strict JSON" of README.md, tried by generated inputs over every class it names.

Each class has its positive control: json_loads_bounded (0.1.0) accepts it, so the test can tell the two apart."""
import json
import os
import random
import re
import subprocess
import sys
import unittest
from unittest import mock

import _common  # noqa: F401
from nucleo.jsonio import (MAX_INT_DIGITS, MAX_JSON_DEPTH, REASONS, JsonRefused, json_loads_bounded,
                           json_loads_strict)

NONCHARACTERS = [chr(c) for c in range(0xFDD0, 0xFDF0)] + [chr(p * 0x10000 + 0xFFFE + i) for p in range(17)
                                                           for i in (0, 1)]
LONE = ["\\ud800", "\\udbff", "\\udc00", "\\udfff", "\\ude00\\ud83d", "\\ud83d x", "\\ud83d\\u0041"]


def rand_name(rnd):
    return "".join(rnd.choice("ab\u00e9\u5b57\U0001F600\"\\/\n ") for _ in range(rnd.randint(0, 5)))


def rand_tree(rnd, depth):
    """A random value as nested ("obj", [(name, value)]) / ("arr", [...]) / scalar, names unique in each object."""
    if depth == 0 or rnd.random() < 0.2:
        return rnd.choice([None, True, False, 0, -7, 2 ** 70, 1.5, -0.0, 1e300, rand_name(rnd)])
    if rnd.random() < 0.5:
        return ("arr", [rand_tree(rnd, depth - 1) for _ in range(rnd.randint(0, 3))])
    names = []
    for _ in range(rnd.randint(1, 4)):
        n = rand_name(rnd) + str(len(names))
        names.append(n)
    return ("obj", [(n, rand_tree(rnd, depth - 1)) for n in names])


def dump(t, ascii_=True):
    if isinstance(t, tuple) and t[0] == "arr":
        return "[" + ",".join(dump(x, ascii_) for x in t[1]) + "]"
    if isinstance(t, tuple):
        return "{" + ",".join(json.dumps(k, ensure_ascii=ascii_) + ":" + dump(v, ascii_) for k, v in t[1]) + "}"
    return json.dumps(t, ensure_ascii=ascii_)


def nodes(t, kind):
    out, stack = [], [t]
    while stack:
        x = stack.pop()
        if isinstance(x, tuple):
            if x[0] == kind:
                out.append(x)
            stack.extend(v for _, v in x[1]) if x[0] == "obj" else stack.extend(x[1])
    return out


def with_slot(rnd, value_text):
    """A random tree with `value_text` placed as a value at a random level (as an array item or a member)."""
    while True:
        t = rand_tree(rnd, rnd.randint(0, 5))
        holders = nodes(t, "arr") + nodes(t, "obj")
        if holders:
            break
        if rnd.random() < 0.3:
            return value_text
    h = rnd.choice(holders)
    mark = "\x00MARK\x00"
    if h[0] == "arr":
        h[1].insert(rnd.randint(0, len(h[1])), mark)
    else:
        h[1].insert(rnd.randint(0, len(h[1])), ("slot\u00a7", mark))
    return dump(t).replace(json.dumps(mark), value_text, 1)


def refused(text, **kw):
    try:
        json_loads_strict(text, **kw)
    except JsonRefused as e:
        assert e.reason in REASONS, e.reason
        return e.reason
    return None


class Accepted(unittest.TestCase):
    def test_valid_trees_read_as_json_loads(self):
        rnd = random.Random(20261207)
        for i in range(1500):
            t = rand_tree(rnd, rnd.randint(0, 6))
            for text in (dump(t), dump(t, ascii_=False)):
                self.assertEqual(json_loads_strict(text), json.loads(text), (i, text))
                self.assertEqual(json_loads_strict(text.encode("utf-8")), json.loads(text), i)
                self.assertEqual(json_loads_strict(bytearray(text.encode("utf-8"))), json.loads(text), i)
                self.assertEqual(json_loads_strict(" \t\r\n" + text + "\n "), json.loads(text), i)

    def test_pairs_and_boundaries_that_are_allowed(self):
        self.assertEqual(json_loads_strict('"\\ud83d\\ude00"'), "\U0001F600")
        self.assertEqual(json_loads_strict('"\\uFFFD\\uFDCF\\uFDF0"'), "\ufffd\ufdcf\ufdf0")
        self.assertEqual(json_loads_strict("9" * MAX_INT_DIGITS), int("9" * MAX_INT_DIGITS))
        self.assertEqual(json_loads_strict("-" + "9" * MAX_INT_DIGITS), -int("9" * MAX_INT_DIGITS))
        self.assertEqual(json_loads_strict("1.7976931348623157e308"), 1.7976931348623157e308)
        self.assertEqual(json_loads_strict("[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH), json.loads(
            "[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH))
        self.assertEqual(json_loads_strict('{"a":{"a":1},"b":[{"a":2},{"a":3}]}')["b"][1], {"a": 3})


class Refused(unittest.TestCase):
    def test_duplicate_names_at_every_level(self):
        rnd = random.Random(1)
        for i in range(1500):
            t = rand_tree(rnd, rnd.randint(1, 6))
            objs = nodes(t, "obj")
            if not objs:
                continue
            o = rnd.choice(objs)
            name, _ = rnd.choice(o[1])
            o[1].insert(rnd.randint(0, len(o[1])), (name, rand_tree(rnd, 2)))
            text = dump(t, ascii_=rnd.random() < 0.5)
            self.assertEqual(refused(text), "duplicate_key", (i, text))
            self.assertEqual(refused(text.encode("utf-8")), "duplicate_key", i)

    def test_duplicate_after_escapes(self):
        for text in ('{"a":1,"\\u0061":2}', '{"\\u00e9":1,"\u00e9":2}', '{"\\ud83d\\ude00":1,"\U0001F600":1}',
                     '{"x":{"\\/":1,"/":1}}'):
            self.assertEqual(refused(text), "duplicate_key", text)
        with self.assertRaises(JsonRefused) as c:              # the detail is the name, cut at 64 characters
            json_loads_strict('{"%s":1,"%s":2}' % ("k" * 100, "k" * 100))
        self.assertEqual((c.exception.reason, c.exception.detail), ("duplicate_key", "k" * 64))

    def test_constants_numbers_and_integers(self):
        rnd = random.Random(2)
        for i in range(600):
            c = rnd.choice(["NaN", "Infinity", "-Infinity"])
            self.assertEqual(refused(with_slot(rnd, c)), "non_json_constant", i)
            n = rnd.choice(["1e400", "-1e400", "1e309", "1.8e308", "-9" + "9" * 400 + ".0e10"])
            self.assertEqual(refused(with_slot(rnd, n)), "number_not_finite", (i, n))
            d = "%s%s" % (rnd.choice(["", "-"]), "1" + "0" * (MAX_INT_DIGITS + rnd.randint(0, 3000)))
            self.assertEqual(refused(with_slot(rnd, d)), "integer_too_long", i)

    def test_a_refused_number_is_not_repeated(self):   # a number may be a secret: the detail is its length
        for text, want in (("12345678901234567e400", ("number_not_finite", "21 characters")),
                           ("-" + "7" * 4301, ("integer_too_long", "4301 digits"))):
            with self.assertRaises(JsonRefused) as cm:
                json_loads_strict(text)
            self.assertEqual((cm.exception.reason, cm.exception.detail), want)

    @unittest.skipUnless(hasattr(sys, "set_int_max_str_digits"), "Python without the CVE-2020-10735 limit")
    def test_integer_bound_does_not_follow_the_process_limit(self):
        old = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(0)          # no limit in the process: ours stays
            self.assertEqual(refused("1" * (MAX_INT_DIGITS + 1)), "integer_too_long")
            self.assertEqual(json_loads_bounded("1" * (MAX_INT_DIGITS + 1)), int("1" * (MAX_INT_DIGITS + 1)))  # control
            sys.set_int_max_str_digits(640)        # a lower limit of the caller: refused with our reason, not a bare error
            self.assertEqual(refused("1" * 1000), "integer_too_long")
        finally:
            sys.set_int_max_str_digits(old)

    def test_lone_surrogates_and_noncharacters_in_names_and_strings(self):
        rnd = random.Random(3)
        for i in range(800):
            bad = rnd.choice(LONE)
            s = '"a%sb"' % bad
            self.assertEqual(refused(with_slot(rnd, s)), "lone_surrogate", (i, bad))
            self.assertEqual(refused(with_slot(rnd, "{%s:1}" % s)), "lone_surrogate", (i, bad))
            nc = rnd.choice(NONCHARACTERS)
            raw, esc = json.dumps(nc, ensure_ascii=False), json.dumps(nc)
            for v in (raw, esc, "{%s:0}" % raw, "{%s:0}" % esc):
                self.assertEqual(refused(with_slot(rnd, v)), "noncharacter", (i, hex(ord(nc)), v))
            self.assertEqual(refused(with_slot(rnd, raw).encode("utf-8")), "noncharacter", i)
        for c in ("\ud800", "\udfff"):             # the character itself in a str, never valid UTF-8 as bytes
            self.assertEqual(refused('"%s"' % c), "lone_surrogate")
            self.assertEqual(refused(('"%s"' % c).encode("utf-8", "surrogatepass")), "not_utf8")

    def test_encodings_bom_and_trailing_text(self):
        rnd = random.Random(4)
        for i in range(300):
            text = dump(rand_tree(rnd, rnd.randint(0, 4)), ascii_=False)
            self.assertEqual(refused(b"\xef\xbb\xbf" + text.encode("utf-8")), "bom", i)
            self.assertEqual(refused("\ufeff" + text), "bom", i)
            enc = rnd.choice(["utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"])
            self.assertIn(refused(text.encode(enc)), ("not_utf8", "not_json", "trailing_data"), (i, enc))  # NULs
            tail = rnd.choice([" x", " 1", " {}", "[]", ",", "\x00", " //c", "\ufeff", " null"])
            self.assertIn(refused(text + tail), ("trailing_data", "not_json"), (i, tail))
            if text[-1] in "]}\"" and tail.strip() and tail.strip()[0] in "x1{[n":
                self.assertEqual(refused(text + tail), "trailing_data", (i, tail))
        self.assertEqual(refused(b"\xef\xbb\xbf\xff"), "bom")   # a mark first, then bytes that are not UTF-8: the mark
        self.assertEqual(refused("{}{}"), "trailing_data")
        self.assertEqual(refused(""), "not_json")
        self.assertEqual(refused("\u0661"), "not_json")          # ARABIC-INDIC DIGIT ONE is not a JSON digit
        self.assertEqual(refused('"\x01"'), "not_json")
        for x in (None, 1, 1.0, [], {}, memoryview(b"1"), object()):
            self.assertEqual(refused(x), "input_type", type(x))

    def test_depth(self):
        rnd = random.Random(5)
        for i in range(200):
            bound = rnd.choice([0, 1, 2, 7, 64, MAX_JSON_DEPTH])
            n = bound + 1
            inner = "[" * n + "]" * n if rnd.random() < 0.5 else '{"a":' * n + "1" + "}" * n
            self.assertEqual(refused(inner, max_depth=bound), "too_deep", (i, bound))
        self.assertEqual(refused("[" * 200000 + "]" * 200000, max_depth=10 ** 6), "too_deep")   # the parser's stack
        for bad in (-1, True, 1.0, "3"):
            with self.assertRaises(ValueError):
                json_loads_strict("1", max_depth=bad)

    def test_nothing_else_is_raised(self):
        """Mutated and random inputs: a value equal to json.loads's, or JsonRefused with a reason of REASONS."""
        rnd = random.Random(6)
        alphabet = '{}[]:,"\\ae0129.-+Ee nultrfsNaIiy\t\n\x00\u0661\ufeff\ud800\U0001F600\ufdd0'
        for i in range(4000):
            if rnd.random() < 0.5:
                text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30)))
            else:
                text = list(dump(rand_tree(rnd, 4)))
                for _ in range(rnd.randint(1, 3)):
                    text.insert(rnd.randint(0, len(text)), rnd.choice(alphabet))
                text = "".join(text)
            for x in (text, text.encode("utf-8", "surrogatepass")):
                try:
                    got = json_loads_strict(x)
                except JsonRefused as e:
                    self.assertIn(e.reason, REASONS, (i, x))
                    continue
                self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(json.loads(x), sort_keys=True), (i, x))


class PositiveControlOnTheBoundedLoader(unittest.TestCase):
    """What 0.1.0 (dd6317f) accepted in silence: json_loads_bounded is unchanged, so each case still reads there."""

    def test_bounded_accepts_what_strict_refuses(self):
        self.assertEqual(json_loads_bounded('{"a":1,"a":2}'), {"a": 2})
        self.assertEqual(json_loads_bounded('{"x":{"a":1,"a":2}}'), {"x": {"a": 2}})
        self.assertNotEqual(json_loads_bounded("[NaN]")[0], json_loads_bounded("[NaN]")[0])
        self.assertEqual(json_loads_bounded("[-Infinity, 1e400]"), [float("-inf"), float("inf")])
        self.assertEqual(json_loads_bounded('"\\ud800"'), "\ud800")
        self.assertEqual(json_loads_bounded('"\\ufdd0"'), "\ufdd0")
        self.assertEqual(json_loads_bounded(b"\xef\xbb\xbf{}"), {})
        self.assertEqual(json_loads_bounded('{"a":1}'.encode("utf-16")), {"a": 1})
        with self.assertRaises(RecursionError):
            json_loads_bounded("[" * 200000 + "]" * 200000, max_depth=10 ** 6)


class DigitsOfOtherScripts(unittest.TestCase):
    """json without its C module, up to Python 3.11, read a digit of any script as a digit: {"a": 1\uff16} was 16 there
    and not JSON elsewhere. That reader is put back here on every Python."""

    TEXTS = [t % d for d in "\uff16\u0666\u096c\U0001d7d4" for t in
             ("1%s", '{"a": 1%s}', "[-1%s]", "1.%s", "1.5%s", "1e%s", "1e+1%s", "0.1e-1%s")]

    def _old_reader(self):
        number = re.compile(r"(-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?", re.VERBOSE | re.MULTILINE | re.DOTALL)
        def decode_uxxxx(s, pos):                   # json/decoder.py up to Python 3.11
            esc = s[pos + 1:pos + 5]
            if len(esc) == 4 and esc[1] not in "xX":
                try:
                    return int(esc, 16)
                except ValueError:
                    pass
            raise json.JSONDecodeError("Invalid \\uXXXX escape", s, pos)

        for target, name, value in ((json.scanner, "NUMBER_RE", number),
                                    (json.scanner, "make_scanner", json.scanner.py_make_scanner),
                                    (json.decoder, "scanstring", json.decoder.py_scanstring),
                                    (json.decoder, "_decode_uXXXX", decode_uxxxx)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_refused_by_the_reader_of_this_python(self):
        for text in self.TEXTS:
            with self.subTest(text=ascii(text)), self.assertRaises(JsonRefused):
                json_loads_strict(text)

    def test_refused_by_the_reader_written_in_python(self):
        self._old_reader()
        self.assertEqual(json.loads("1\uff16", parse_int=int), 16)      # positive control: this reader takes it (with a
        # hook json.loads makes a new decoder; without, it keeps the one made at import)
        for text in self.TEXTS:
            for form in (text, text.encode("utf-8")):
                with self.subTest(text=ascii(text)), self.assertRaises(JsonRefused) as c:
                    json_loads_strict(form)
                self.assertEqual(c.exception.reason, "not_json")
        self.assertEqual(json_loads_strict('{"\uff16": [16, -1.5e1, "\uff16"]}'), {"\uff16": [16, -15.0, "\uff16"]})


class EscapesWithoutFourHexDigits(DigitsOfOtherScripts):
    """The same reader took the four characters after a backslash-u with int(x, 16): a sign, a space, an underscore and the
    digits of another script made a character there ("\\u+041" was "A"), and "\\u-041" was a bare ValueError of chr()."""

    TEXTS = [t % e for e in ("+041", " 041", "0_41", "\uff10\uff10\uff14\uff11", "00\uff14\uff11", "004\u0661", "-041",
                             "0x41", "041", "004", "", "004g", "00G1", "\t041", "+0_1")
             for t in ('"\\u%s"', '{"\\u%s": 1}', '["a\\\\\\u%s"]', '"\\ud83d\\u%s"')]
    KEPT = [('"\\u0041\\u00e9\\uD83D\\uDE00\\uabCD"', "A\u00e9\U0001f600\uabcd"), ('"\\\\u+041"', "\\u+041"),
            ('"\\\\\\u0041"', "\\A"), ('"\\\\\\\\u-041 \\\\u"', "\\\\u-041 \\u"),
            ('{"\\\\u": "\\\\u\uff10\uff10\uff14\uff11"}', {"\\u": "\\u\uff10\uff10\uff14\uff11"}),
            ('"\\"\\\\u 041"', '"\\u 041'), ('"u+041 \\n\\/u"', "u+041 \n/u")]

    def test_refused_by_the_reader_written_in_python(self):
        self._old_reader()
        self.assertEqual(json.loads('"\\u+041"', parse_int=int), "A")           # positive control: this reader takes it
        for text in self.TEXTS:
            for form in (text, text.encode("utf-8")):
                with self.subTest(text=ascii(text)), self.assertRaises(JsonRefused) as c:
                    json_loads_strict(form)
                self.assertEqual(c.exception.reason, "not_json")
        self.test_kept()

    def test_kept(self):
        for text, value in self.KEPT:
            for form in (text, text.encode("utf-8")):
                with self.subTest(text=ascii(text)):
                    self.assertEqual(json_loads_strict(form), value)

    def test_a_refusal_of_a_hook_keeps_its_reason(self):
        self._old_reader()
        for text, reason in (('{"a": 1, "a": 2}', "duplicate_key"), ("[NaN]", "non_json_constant"),
                             ("1e400", "number_not_finite"), ("1" * (MAX_INT_DIGITS + 1), "integer_too_long")):
            with self.subTest(text=text[:20]), self.assertRaises(JsonRefused) as c:
                json_loads_strict(text)
            self.assertEqual(c.exception.reason, reason)


class WithoutTheCModule(unittest.TestCase):
    """The reader this Python has when its C module `_json` is missing, in a process of its own: up to Python 3.11 it is the
    one the two classes above put back."""

    def test_both_classes_are_refused_and_the_rest_is_kept(self):
        code = ("import sys; sys.modules['_json'] = None; sys.path[:0] = [%r, %r]\n"
                "import json.scanner, test_jsonio_strict as t\n"
                "assert json.scanner.c_make_scanner is None\n"
                "n = 0\n"
                "for text in t.DigitsOfOtherScripts.TEXTS + t.EscapesWithoutFourHexDigits.TEXTS:\n"
                "    try:\n"
                "        t.json_loads_strict(text)\n"
                "    except t.JsonRefused:\n"
                "        n += 1\n"
                "for text, value in t.EscapesWithoutFourHexDigits.KEPT:\n"
                "    assert t.json_loads_strict(text) == value, ascii(text)\n"
                "print(n)\n" % (_common.ROOT, os.path.dirname(os.path.abspath(__file__))))
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=120)
        self.assertEqual((r.returncode, r.stdout.strip()),
                         (0, str(len(DigitsOfOtherScripts.TEXTS) + len(EscapesWithoutFourHexDigits.TEXTS)).encode()),
                         r.stderr.decode("utf-8", "replace")[-600:])


if __name__ == "__main__":
    unittest.main()
