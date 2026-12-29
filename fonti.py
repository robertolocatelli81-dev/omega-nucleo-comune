#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Where the pinned sources of a work stand today (README.md, "Sources that move", format omega-sources/1).
  fonti.py check SOURCES.json
Exit 0 every source is where it was pinned; 1 at least one moved; 2 none moved and at least one could not be read;
3 the file is refused (before any request) or the command line is not this one. It reads, it never writes."""
import hashlib
import http.client
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from nucleo.jsonio import JsonRefused, json_loads_bounded, json_loads_strict  # noqa: E402

FORMAT = "omega-sources/1"
KEYS = ("format", "sources")
SOURCE_KEYS = ("id", "kind", "pinned", "ref", "why")
KINDS = ("github-release", "github-commit", "ietf-draft", "pypi", "url-sha256")
MAX_SOURCES, MAX_TEXT, MAX_BODY, TIMEOUT = 200, 300, 64 << 20, 30
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_REPO = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}"
_REF = {
    "github-release": re.compile(_REPO + r"\Z"),
    "github-commit": re.compile(_REPO + r"@[A-Za-z0-9._/-]{1,100}(:[^\x00-\x1f\x7f:]{1,200})?\Z"),
    "ietf-draft": re.compile(r"draft-[a-z0-9-]{1,100}\Z"),
    "pypi": re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?\Z"),
    "url-sha256": re.compile(r"https://[^\s\x00-\x1f\x7f]{1,290}\Z"),
}
_PINNED = {
    "github-release": re.compile(r"[^\s]{1,300}\Z"),
    "pypi": re.compile(r"[A-Za-z0-9.+!_-]{1,64}\Z"),
    "github-commit": re.compile(r"[0-9a-f]{40}\Z"),
    "ietf-draft": re.compile(r"[0-9]{2} [A-Za-z][A-Za-z -]{0,40}\Z"),
    "url-sha256": re.compile(r"[0-9a-f]{64}\Z"),
}


class Refused(ValueError):
    pass


class Unreachable(Exception):
    pass


def load(text: str) -> list:
    """The sources of an omega-sources/1 file; anything outside the format raises Refused with the reason."""
    try:
        doc = json_loads_strict(text)
    except (JsonRefused, ValueError) as e:
        raise Refused(f"not strict JSON: {e}") from None
    if not isinstance(doc, dict) or tuple(sorted(doc)) != KEYS:
        raise Refused(f"the file must be an object with exactly the members {', '.join(KEYS)}")
    if doc["format"] != FORMAT:
        raise Refused(f"format is not {FORMAT}")
    src = doc["sources"]
    if not isinstance(src, list) or not 1 <= len(src) <= MAX_SOURCES:
        raise Refused(f"sources must be a list of 1 to {MAX_SOURCES} objects")
    seen = set()
    for i, s in enumerate(src):
        if not isinstance(s, dict) or tuple(sorted(s)) != SOURCE_KEYS:
            raise Refused(f"sources[{i}] must be an object with exactly the members {', '.join(SOURCE_KEYS)}")
        for k in SOURCE_KEYS:
            v = s[k]
            if (not isinstance(v, str) or not 1 <= len(v) <= MAX_TEXT or v != v.strip()
                    or re.search("[\x00-\x1f\x7f-\x9f\u2028\u2029]", v)):
                raise Refused(f"sources[{i}].{k} must be a string of 1 to {MAX_TEXT} characters without control characters"
                              " and without spaces at its ends")
        if not _ID.match(s["id"]) or s["id"] in seen:
            raise Refused(f"sources[{i}].id is not [a-z0-9][a-z0-9._-]{{0,63}} or is repeated")
        seen.add(s["id"])
        if s["kind"] not in KINDS:
            raise Refused(f"sources[{i}].kind is not one of {', '.join(KINDS)}")
        if not _REF[s["kind"]].match(s["ref"]):
            raise Refused(f"sources[{i}].ref is not a {s['kind']} reference")
        if s["kind"] in _PINNED and not _PINNED[s["kind"]].match(s["pinned"]):
            raise Refused(f"sources[{i}].pinned is not the form of a {s['kind']} pin")
    return src


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise Unreachable(f"redirect to a URL that is not https: {newurl[:80]}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != "api.github.com":
            new.remove_header("Authorization")   # urllib carries every header to the new host
        return new


def fetch(url: str, *, digest: bool = False):
    """GET over https: the JSON of the body, or with digest=True its SHA-256. Any failure raises Unreachable."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise Unreachable("not https")
    headers = {"User-Agent": "omega-nucleo-fonti/1", "Accept": "*/*" if digest else "application/json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and urllib.parse.urlsplit(url).hostname == "api.github.com":
        headers["Authorization"] = "Bearer " + token
    try:
        req = urllib.request.Request(url, headers=headers)  # noqa: S310 - https only (checked above)
        # https only: the scheme is checked above and _HttpsOnly refuses a redirect to another one
        with urllib.request.build_opener(_HttpsOnly).open(req, timeout=TIMEOUT) as r:  # noqa: S310  # nosec B310
            h, body, n = hashlib.sha256(), bytearray(), 0
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                n += len(chunk)
                if n > (MAX_BODY if digest else 16 << 20):
                    raise Unreachable("body too large")
                h.update(chunk) if digest else body.extend(chunk)
            if getattr(r, "length", None):   # what is left of Content-Length: read(n) ends a cut answer without an error
                raise Unreachable("the answer is cut: fewer octets than its Content-Length")
    except Unreachable:
        raise
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:   # a broken answer is unreachable
        raise Unreachable(f"{type(e).__name__}: {str(e)[:120]}") from None
    if digest:
        return h.hexdigest()
    try:
        return json_loads_bounded(bytes(body).decode("utf-8"))   # 512 levels, on every Python
    except ValueError:
        raise Unreachable("the answer is not JSON") from None


def _field(doc, *path):
    for p in path:
        if isinstance(p, int):
            if not isinstance(doc, list) or len(doc) <= p:
                raise Unreachable("the answer has not the expected form")
        elif not isinstance(doc, dict) or p not in doc:
            raise Unreachable("the answer has not the expected form")
        doc = doc[p]
    if not isinstance(doc, str) or not doc:
        raise Unreachable("the answer has not the expected form")
    return doc


def today(s: dict, get=fetch) -> str:
    """The value of source `s` today, in the form of its pin."""
    k, ref = s["kind"], s["ref"]
    q = urllib.parse.quote
    if k == "github-release":
        return _field(get(f"https://api.github.com/repos/{ref}/releases/latest"), "tag_name")
    if k == "github-commit":
        repo, _, rest = ref.partition("@")
        branch, _, path = rest.partition(":")
        url = f"https://api.github.com/repos/{repo}/commits?sha={q(branch, safe='')}&per_page=1"
        answer = get(url + (f"&path={q(path, safe='')}" if path else ""))
        if answer == []:
            raise Unreachable(f"no commit on {branch}" + (f" touches {path}" if path else ""))
        return _field(answer, 0, "sha")
    if k == "ietf-draft":
        d = get(f"https://datatracker.ietf.org/doc/{ref}/doc.json")
        return f"{_field(d, 'rev')} {_field(d, 'state')}"
    if k == "pypi":
        return _field(get(f"https://pypi.org/pypi/{q(ref, safe='')}/json"), "info", "version")
    return get(ref, digest=True)


def check(sources: list, get=fetch, out=print) -> int:
    moved = unreachable = 0
    for s in sources:
        try:
            now = today(s, get)
        except Unreachable as e:
            unreachable += 1
            out(f"UNREACHABLE {s['id']} {e}")
            continue
        if now == s["pinned"]:
            out(f"SAME {s['id']} {now}")
        else:
            moved += 1
            out(f"MOVED {s['id']} {s['pinned']} -> {now} ({s['why']})")
    return 1 if moved else 2 if unreachable else 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    for st in (sys.stdout, sys.stderr):   # Windows writes pipes in the ANSI code page; "->" and names may be UTF-8
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8")
    if len(argv) != 2 or argv[0] != "check":
        print("usage: fonti.py check SOURCES.json", file=sys.stderr)
        return 3
    try:
        if not stat.S_ISREG(os.stat(argv[1]).st_mode):   # a FIFO would block the open below
            raise Refused("not a regular file")
        with open(argv[1], "rb") as f:
            raw = f.read((1 << 20) + 1)   # classe-ok: C190 a local file, not an answer from the network
        if len(raw) > 1 << 20:
            raise Refused("the file is larger than 1 MiB")
        sources = load(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, Refused) as e:
        print(f"REFUSED {argv[1]}: {e}", file=sys.stderr)
        return 3
    return check(sources)


if __name__ == "__main__":
    sys.exit(main())
