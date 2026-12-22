# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""unittest with a time for each test: `python tests/timed.py <seconds> <arguments of unittest>`.

A test that runs longer stops the run: faulthandler writes where every thread is and the process exits with 1. The name
of the test is on the line before (-v). For the CI: a job stopped by its own time leaves no log to read."""
import faulthandler
import sys
import unittest


class Result(unittest.TextTestResult):
    seconds = 0

    def startTest(self, test):
        super().startTest(test)
        self.stream.flush()
        faulthandler.dump_traceback_later(self.seconds, exit=True)

    def stopTest(self, test):
        faulthandler.cancel_dump_traceback_later()
        super().stopTest(test)


class Runner(unittest.TextTestRunner):
    resultclass = Result


if __name__ == "__main__":
    Result.seconds = int(sys.argv[1])
    unittest.main(module=None, argv=["unittest"] + sys.argv[2:], testRunner=Runner)
