# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""files.read_regular: a regular file within a limit; a FIFO, a device, a folder or a file that changes is refused."""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import _common  # noqa: F401  (the repository root on sys.path)
from nucleo import files
from nucleo.files import ReadRefused, read_regular


class ReadRegular(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.f = os.path.join(self.d, "a.json")
        with open(self.f, "wb") as fh:
            fh.write(b"x" * 100)

    def test_regular_file_within_and_at_the_limit(self):
        self.assertEqual(read_regular(self.f, 1000), b"x" * 100)
        self.assertEqual(read_regular(self.f, 100), b"x" * 100)
        empty = os.path.join(self.d, "e")
        open(empty, "wb").close()
        self.assertEqual(read_regular(empty, 0), b"")

    def test_a_huge_limit_reserves_nothing(self):
        """At most one byte past the size is asked of read(): read(limit + 1) with this limit fails (no such memory)."""
        self.assertEqual(read_regular(self.f, 2 ** 62), b"x" * 100)

    def test_over_the_limit(self):
        with self.assertRaisesRegex(ReadRefused, "over 99 bytes"):
            read_regular(self.f, 99)
        with self.assertRaisesRegex(ReadRefused, "over 0 bytes"):
            read_regular(self.f, 0)

    def test_folder(self):
        with self.assertRaisesRegex(ReadRefused, "not a regular file"):
            read_regular(self.d, 1000)

    def test_folder_whose_open_the_system_refuses(self):
        """Windows: os.open of a folder is PermissionError before any fstat; the answer is the same ReadRefused. A file
        the caller may not read stays PermissionError."""
        with mock.patch.object(files.os, "open", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(ReadRefused, "not a regular file"):
                read_regular(self.d, 1000)
            with self.assertRaises(PermissionError):
                read_regular(self.f, 1000)

    def test_missing(self):
        with self.assertRaises(FileNotFoundError):
            read_regular(os.path.join(self.d, "none"), 10)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs on this system")
    def test_fifo_without_a_writer_is_refused_at_once(self):
        """Without O_NONBLOCK open() of a FIFO with no writer waits for ever: run in a thread with a deadline."""
        fifo = os.path.join(self.d, "pipe")
        os.mkfifo(fifo)
        out = []

        def run():
            try:
                read_regular(fifo, 10)
                out.append("read")
            except ReadRefused as e:
                out.append(str(e))
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(10)
        self.assertFalse(t.is_alive(), "read_regular blocked on a FIFO")
        self.assertEqual(len(out), 1)
        self.assertIn("not a regular file", out[0])

    @unittest.skipUnless(os.path.exists(os.devnull) and os.name != "nt", "no character device to open")
    def test_device(self):
        with self.assertRaisesRegex(ReadRefused, "not a regular file"):
            read_regular(os.devnull, 10)

    def _changing(self, after):
        """os.fstat answers the real values first, then `after(real)` for the fstat taken after the read."""
        real = os.fstat
        calls = []

        def fake(fd):
            st = real(fd)
            calls.append(1)
            return after(st) if len(calls) == 2 else st
        return mock.patch.object(files.os, "fstat", fake)

    @staticmethod
    def _stat(st, **kw):
        fields = {k: getattr(st, k) for k in ("st_mode", "st_size", "st_mtime_ns")}
        fields.update(kw)
        return mock.Mock(**fields)

    def test_grown_shortened_or_rewritten_while_read(self):
        for name, after in (("grown", lambda st: self._stat(st, st_size=st.st_size + 5)),
                            ("shortened", lambda st: self._stat(st, st_size=st.st_size - 5)),
                            ("rewritten", lambda st: self._stat(st, st_mtime_ns=st.st_mtime_ns + 1))):
            with self.subTest(name), self._changing(after):
                with self.assertRaisesRegex(ReadRefused, "changed while being read"):
                    read_regular(self.f, 1000)

    def test_fewer_bytes_than_the_size(self):
        """The size fstat gives once the file is open, and fewer bytes come: a part of the file."""
        real = os.fstat
        with mock.patch.object(files.os, "fstat", lambda fd: self._stat(real(fd), st_size=150)):
            with self.assertRaisesRegex(ReadRefused, "changed while being read"):
                read_regular(self.f, 1000)

    def test_more_bytes_than_the_size(self):
        real = os.fstat
        with mock.patch.object(files.os, "fstat", lambda fd: self._stat(real(fd), st_size=50)):
            with self.assertRaisesRegex(ReadRefused, "changed while being read"):
                read_regular(self.f, 1000)

    def test_descriptor_closed_when_refused(self):
        closed = []
        real_close = os.close
        with mock.patch.object(files.os, "close", lambda fd: (closed.append(fd), real_close(fd))):
            with self.assertRaises(ReadRefused):
                read_regular(self.d if os.name != "nt" else self.f, 0 if os.name == "nt" else 10)   # nt: over 0 bytes
        if os.name != "nt":
            self.assertEqual(len(closed), 1)

    def test_limit_is_an_int_not_negative_checked_before_the_open(self):
        """NaN: every comparison false, a file of any size was returned; -2: read(-1), the whole file in memory."""
        with mock.patch.object(files.os, "open", side_effect=AssertionError("opened")):
            for bad in (float("nan"), float("inf"), 1000.0, True, None, "1000", 2.5):
                with self.subTest(bad), self.assertRaises(TypeError):
                    read_regular(self.f, bad)
            for bad in (-1, -2, -3, -2 ** 70):
                with self.subTest(bad), self.assertRaises(ValueError) as c:
                    read_regular(self.f, bad)
                self.assertNotIsInstance(c.exception, ReadRefused)

    def test_refusal_is_a_value_error_and_not_an_os_error(self):
        self.assertTrue(issubclass(ReadRefused, ValueError))
        self.assertFalse(issubclass(ReadRefused, OSError))

    class _Spy:
        def __init__(self, f, asked):
            self.f, self.asked = f, asked

        def read(self, n):
            self.asked.append(n)
            data = self.f.read(n)
            return data if len(self.asked) != self.other else b"y" + data[1:]

        def seek(self, n):
            return self.f.seek(n)

        other = 0   # the reading (1, 2, ...) that answers other bytes

        def fileno(self):
            return self.f.fileno()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.f.close()

    def test_read_is_asked_for_one_byte_past_the_smaller_of_size_and_limit_and_the_file_is_closed(self):
        asked, opened = [], []
        real = os.fdopen

        def fdopen(fd, mode):
            opened.append(self._Spy(real(fd, mode), asked))
            return opened[-1]
        with mock.patch.object(files.os, "fdopen", fdopen):
            self.assertEqual(read_regular(self.f, 1000), b"x" * 100)
            with self.assertRaisesRegex(ReadRefused, "over 10 bytes"):
                read_regular(self.f, 10)          # 11 bytes asked of a file of 100: the limit bounds the memory
        self.assertEqual(asked, [101, 100, 11, 11])
        self.assertEqual([s.f.closed for s in opened], [True, True])

    def test_two_readings_that_differ(self):
        """Same size, same modification time, other bytes at the second reading: rewritten in place within one tick."""
        real = os.fdopen
        for other in (1, 2):
            def fdopen(fd, mode, other=other):
                spy = self._Spy(real(fd, mode), [])
                spy.other = other
                return spy
            with self.subTest(other), mock.patch.object(files.os, "fdopen", fdopen):
                with self.assertRaisesRegex(ReadRefused, "changed while being read"):
                    read_regular(self.f, 1000)

    def test_shortened_to_exactly_the_limit(self):
        """Size 150 over the limit of 100, and exactly 100 bytes come: a part of the file, not a file within the limit."""
        real = os.fstat
        with mock.patch.object(files.os, "fstat", lambda fd: self._stat(real(fd), st_size=150)):
            with self.assertRaisesRegex(ReadRefused, "changed while being read"):
                read_regular(self.f, 100)

    @unittest.skipUnless(hasattr(os, "openpty") and hasattr(os, "O_NOCTTY"), "no pseudo-terminal on this system")
    def test_a_terminal_does_not_become_the_controlling_terminal(self):
        """A session leader without a terminal that opens one without O_NOCTTY takes it as its controlling terminal."""
        code = ("import os, sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from nucleo.files import ReadRefused, read_regular\n"
                "def has_tty():\n"
                "    try:\n"
                "        os.close(os.open('/dev/tty', os.O_RDWR))\n"
                "        return True\n"
                "    except OSError:\n"
                "        return False\n"
                "m, s = os.openpty()\n"
                "name = os.ttyname(s)\n"
                "if has_tty():\n"
                "    sys.exit(4)\n"
                "try:\n"
                "    read_regular(name, 10)\n"
                "    sys.exit(3)\n"
                "except ReadRefused:\n"
                "    pass\n"
                "took = has_tty()\n"
                "os.close(os.open(name, os.O_RDWR))\n"       # the control: a plain open does take it
                "sys.exit(1 if took else (0 if has_tty() else 5))\n")
        r = subprocess.run([sys.executable, "-B", "-c", code, _common.ROOT], start_new_session=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        if r.returncode == 5:
            self.skipTest("a plain open of a terminal does not make it the controlling one here")
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
