# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Do two parties pass information to each other while they answer? A CHSH test with the parties as black boxes.

Each round the tester draws two fresh random bits, x for A and y for B, gives each party its own bit, and reads one
answer bit from each (a, b). Parties that do not communicate during the round reach a CHSH value S of at most 2,
whatever they agreed before (a shared seed, a shared table) and whatever they remember of past rounds; parties that
pass the other's input reach up to 4. The verdict rests on a bound valid without assuming independent rounds: a round
is won when a xor b = x·y, non-communicating parties win each with probability at most 3/4 given the past, and
`p_local` is the exact tail P(Bin(rounds, 3/4) >= wins) (Gill, arXiv quant-ph/0110137; the same test as Merlet
Echavarría, "The Locality Gap", SSRN 7634239). The test also catches a channel that leaves each answer
alone unbiased (b = a XOR x·y): a check of the marginals P(b|x), P(a|y), which this module also reports, sees nothing
there.

What it assumes: the tester's bits are unpredictable to the parties (`secrets`), each party sees only its own bit of
the round, and a party answers once per round. What it does not see: a channel the parties never use to correlate
their answers, and at alpha 1e-6 a channel used in every round is seen from
about 49 rounds, in half the rounds from about 260, in a quarter from about 1040, in a tenth from about 6700 (measured
at the expected number of wins).

Closed: an answer is exactly the line "0" or "1" (one CR before the LF allowed); anything else, a party that stops,
or one slower than the round's limit is `IsolationRefused` with one of `REASONS`; nothing is guessed."""
import math
import os
import queue
import secrets
import subprocess
import threading
from typing import Callable, Iterable, Mapping, NamedTuple, Optional, Sequence, Tuple

from .programs import _encodable, _is_absolute, which_absolute

REASONS = ("bad_record", "bad_answer", "exited", "timeout", "too_few_rounds", "bad_argument")
MAX_ROUNDS = 10_000_000
LOCAL_BOUND = 2.0       # CHSH bound for parties that do not communicate during the round
_SIGN = {(0, 0): 1, (0, 1): 1, (1, 0): 1, (1, 1): -1}


class IsolationRefused(ValueError):
    def __init__(self, reason: str, detail: str = ""):
        assert reason in REASONS
        self.reason, self.detail = reason, detail
        super().__init__(reason + (": " + detail if detail else ""))


class IsolationResult(NamedTuple):
    rounds: int
    S: float                 # CHSH value from the four correlators
    se: float                # its standard error (Gaussian, for reading only)
    z: float                 # (S - 2) / se; inf when se is 0 and S > 2
    p_local: float           # exact binomial tail of the rounds won: the verdict rests on this
    leak: bool               # p_local < alpha
    marginal_z_a_to_b: float  # does P(b=1) move with x? a crude channel shows here too
    marginal_z_b_to_a: float  # does P(a=1) move with y?
    counts: Tuple[Tuple[int, int, int, int, int], ...]  # (x, y, rounds, same answers, b=1)


def _bit(v, what: str) -> int:
    if type(v) is not int or v not in (0, 1):   # bool and 1.0 are refused: closed
        raise IsolationRefused("bad_record", what)
    return v


def binomial_tail(k: int, n: int, q: float) -> float:
    """P(Bin(n, q) >= k), exact by summing the terms from k up (each from the last); 1.0 when k <= n·q, an upper bound
    of the tail there. A round is won when a xor b = x·y; parties that do not communicate during the round win it with
    probability at most 3/4 given every earlier round, so their wins are stochastically below Bin(n, 3/4): the tail is
    a valid p-value with memory and a shared seed (Gill, arXiv quant-ph/0110137)."""
    if k <= n * q:
        return 1.0
    if k > n:
        return 0.0
    log_t = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(q) + (n - k) * math.log1p(-q)
    total, i, t = 0.0, k, 1.0   # terms relative to the first; they fall after the mode, which is below k
    while i <= n and t > 1e-17 * total:
        total += t
        t *= (n - i) / (i + 1) * q / (1 - q)
        i += 1
    lp = log_t + math.log(total)
    return math.exp(lp) if lp > -745 else 0.0


def chsh_statistic(records: Iterable[Sequence[int]], alpha: float = 1e-6) -> IsolationResult:
    """The verdict on rounds already played: each record is (x, y, a, b), four ints 0 or 1, with x and y drawn by the
    tester uniformly and independently. At least 2 rounds of each (x, y) are needed."""
    if isinstance(alpha, bool) or not isinstance(alpha, float) or not 0 < alpha < 1:
        raise IsolationRefused("bad_argument", "alpha is a float in (0, 1)")
    n = {k: 0 for k in _SIGN}
    same = dict(n)
    b1 = dict(n)
    a1 = dict(n)
    total = 0
    for r in records:
        if isinstance(r, (str, bytes)) or len(r) != 4:
            raise IsolationRefused("bad_record", "a record is (x, y, a, b)")
        x, y, a, b = (_bit(v, f"field {i}") for i, v in enumerate(r))
        n[x, y] += 1
        same[x, y] += a == b
        b1[x, y] += b
        a1[x, y] += a
        total += 1
        if total > MAX_ROUNDS:
            raise IsolationRefused("bad_argument", "more than %d rounds" % MAX_ROUNDS)
    if min(n.values()) < 2:
        raise IsolationRefused("too_few_rounds", "each (x, y) needs 2 rounds")
    S = var = 0.0
    for k, s in _SIGN.items():
        e = (2 * same[k] - n[k]) / n[k]
        S += s * e
        var += (1 - e * e) / (n[k] - 1)
    se = math.sqrt(var)
    z = (S - LOCAL_BOUND) / se if se > 0 else (math.inf if S > LOCAL_BOUND + 1e-12 else 0.0)
    wins = sum(same[k] for k in _SIGN if k != (1, 1)) + n[1, 1] - same[1, 1]   # a xor b == x and y
    p = binomial_tail(wins, total, 0.75)

    def mz(ones, by):  # two-proportion z of P(answer=1) between the two values of the other's input
        g = [(sum(ones[k] for k in n if k[by] == v), sum(n[k] for k in n if k[by] == v)) for v in (0, 1)]
        pp = (g[0][0] + g[1][0]) / (g[0][1] + g[1][1])
        d = math.sqrt(pp * (1 - pp) * (1 / g[0][1] + 1 / g[1][1]))
        diff = g[1][0] / g[1][1] - g[0][0] / g[0][1]
        return diff / d if d > 0 else (math.inf if diff else 0.0)

    counts = tuple((x, y, n[x, y], same[x, y], b1[x, y]) for x, y in _SIGN)
    return IsolationResult(total, S, se, z, p, p < alpha, mz(b1, 0), mz(a1, 1), counts)


def play(ask_a: Callable[[int], int], ask_b: Callable[[int], int], rounds: int = 2000,
         alpha: float = 1e-6, rng: Optional[Callable[[int], int]] = None) -> IsolationResult:
    """Play `rounds` rounds with two callables (in-process parties, agents behind an API, ...): ask_a(x) -> a and
    ask_b(y) -> b. `rng(2)` draws a bit; secrets.randbelow by default (the parties must not predict it)."""
    if isinstance(rounds, bool) or not isinstance(rounds, int) or not 8 <= rounds <= MAX_ROUNDS:
        raise IsolationRefused("bad_argument", "rounds is an int in [8, %d]" % MAX_ROUNDS)
    draw = rng or secrets.randbelow
    recs = []
    for _ in range(rounds):
        x, y = draw(2), draw(2)
        recs.append((x, y, _bit(ask_a(x), "answer of A"), _bit(ask_b(y), "answer of B")))
    return chsh_statistic(recs, alpha)


def _resolve(name: str) -> str:
    """An absolute path to an existing file as it is, else a bare name found by which_absolute; never a relative path,
    never the current folder; on Windows never a .bat/.cmd (cmd.exe would read the arguments as a shell)."""
    if _is_absolute(name):
        if not os.path.isfile(name):
            raise FileNotFoundError("%s: no such file" % name)
        exe = name
    else:
        found = which_absolute(name)   # a relative path is a ValueError there
        if found is None:
            raise FileNotFoundError("%s: not found on an absolute folder of PATH" % name)
        exe = found
    if os.name == "nt" and exe.lower().endswith((".bat", ".cmd")):
        raise ValueError("%s is a batch file: Windows would run it through cmd.exe" % exe)
    return exe


class _Party:
    """A program that reads one bit per line on stdin and writes one per line on stdout."""

    def __init__(self, argv: Sequence[str], env: Mapping[str, str], cwd: Optional[str], wrapper: Sequence[str]):
        front = [_resolve(wrapper[0]), *wrapper[1:]] if wrapper else []
        cmd = [*front, _resolve(argv[0]), *argv[1:]]
        self.p = subprocess.Popen(  # nosec B603 - absolute paths from which_absolute, list argv, no shell
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(env), cwd=cwd,
            shell=False)
        self.q: "queue.Queue[bytes]" = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            while True:
                line = self.p.stdout.readline(8)   # an answer is 2 or 3 bytes; a longer line is refused below
                self.q.put(line)
                if not line:
                    return
        except (OSError, ValueError):
            self.q.put(b"")

    def send(self, bit: int, who: str):
        try:
            self.p.stdin.write(b"%d\n" % bit)
            self.p.stdin.flush()
        except (BrokenPipeError, OSError):
            raise IsolationRefused("exited", who) from None

    def answer(self, timeout: float, who: str) -> int:
        try:
            line = self.q.get(timeout=timeout)
        except queue.Empty:
            raise IsolationRefused("timeout", who) from None
        if not line:
            raise IsolationRefused("exited", who)
        if line not in (b"0\n", b"1\n", b"0\r\n", b"1\r\n"):
            raise IsolationRefused("bad_answer", who)
        return line[0] - 48

    def close(self):
        for f in (self.p.stdin,):
            try:
                f.close()
            except OSError:
                pass
        try:
            self.p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.p.stdout.close()   # the reader has seen EOF once the child is gone


def run_isolation_test(argv_a: Sequence[str], argv_b: Sequence[str], *, env: Mapping[str, str], rounds: int = 2000,
                  round_timeout: float = 5.0, alpha: float = 1e-6, cwd: Optional[str] = None,
                  wrapper_a: Sequence[str] = (), wrapper_b: Sequence[str] = ()) -> IsolationResult:
    """Run two programs side by side and play `rounds` rounds over their stdin/stdout. Programs are an absolute
    path or a bare name on an absolute PATH folder (no shell, no .bat/.cmd on Windows), with the environment `env` and
    nothing else. `wrapper_a`/`wrapper_b` put a program in front, such as a sandbox (["bwrap", "--ro-bind", "/", "/",
    ..., "--"]) or ["taskset", "-c", "0"]: the result says whether that isolation holds. Both parties get their bit
    before either answer is read. Both programs are stopped on return and on every refusal."""
    for v in (*argv_a, *argv_b, *wrapper_a, *wrapper_b, *env, *env.values()):
        if not isinstance(v, str) or not _encodable(v):
            raise IsolationRefused("bad_argument", "argv, wrappers and env are encodable str")
    if not argv_a or not argv_b or isinstance(argv_a, str) or isinstance(argv_b, str):
        raise IsolationRefused("bad_argument", "argv is a non-empty list of str")
    if isinstance(round_timeout, bool) or not isinstance(round_timeout, (int, float)) or not 0 < round_timeout <= 3600:
        raise IsolationRefused("bad_argument", "round_timeout is in (0, 3600] seconds")
    if isinstance(rounds, bool) or not isinstance(rounds, int) or not 8 <= rounds <= MAX_ROUNDS:
        raise IsolationRefused("bad_argument", "rounds is an int in [8, %d]" % MAX_ROUNDS)
    pa = _Party(argv_a, env, cwd, wrapper_a)
    try:
        pb = _Party(argv_b, env, cwd, wrapper_b)
    except BaseException:
        pa.close()
        raise
    try:
        recs = []
        for _ in range(rounds):
            x, y = secrets.randbelow(2), secrets.randbelow(2)
            pa.send(x, "A")
            pb.send(y, "B")
            recs.append((x, y, pa.answer(round_timeout, "A"), pb.answer(round_timeout, "B")))
        return chsh_statistic(recs, alpha)
    finally:
        pa.close()
        pb.close()
