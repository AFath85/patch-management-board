"""Vergleich von Debian-Paketversionen (Algorithmus wie dpkg --compare-versions)."""
from __future__ import annotations

import re


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def compare(a: str, b: str) -> int:
    """<0 wenn a<b, 0 wenn gleich, >0 wenn a>b."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return ea - eb
    c = _cmp_part(ua, ub)
    if c:
        return c
    return _cmp_part(ra, rb)


_rpm_re = re.compile(r"(\d+|[A-Za-z]+|~|\^)")


def compare_rpm(a: str, b: str) -> int:
    """Vereinfachter rpmvercmp (Epoch:Version-Release)."""
    def split(v: str):
        epoch = 0
        if ":" in v:
            e, v = v.split(":", 1)
            epoch = int(e) if e.isdigit() else 0
        ver, _, rel = v.partition("-")
        return epoch, ver, rel

    def seg_cmp(x: str, y: str) -> int:
        xs, ys = _rpm_re.findall(x), _rpm_re.findall(y)
        for p, q in zip(xs, ys):
            if p == q:
                continue
            if p == "~" or q == "~":
                return -1 if p == "~" else 1
            if p.isdigit() and q.isdigit():
                return int(p) - int(q) or (1 if p > q else -1)
            if p.isdigit():
                return 1
            if q.isdigit():
                return -1
            return 1 if p > q else -1
        return len(xs) - len(ys)

    ea, va, ra = split(a)
    eb, vb, rb = split(b)
    if ea != eb:
        return ea - eb
    return seg_cmp(va, vb) or seg_cmp(ra, rb)
