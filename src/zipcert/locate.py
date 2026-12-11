"""Damage whose location is not known (corrupted rather than unreadable data).

Premise P0: the damage lies inside a known window W of the payload (from a
failing chunk CRC, a ddrescue map, the user, or by default the payload up to
the first decoding error -- a stream decodes validly up to where its damage
starts, so the damage starts at or before that point).
Premise P1 (stronger): the damage is one run of at most `max_run` whole
sectors inside W.

Under P0 the whole window may be treated as one erasure (sound, but wide).
Under P1 each run is a hypothesis H. A hypothesis is refuted when, with only
that run erased, no completion exists at all: the data before it does not
decode, the stream ends before it, or a route that needs no assumption (final
block, stored block) admits no phase. For every other hypothesis the
certifier gives values; their meet is correct under P1, because the true run
is among them. A byte keeps the weakest tier any hypothesis gives it. The
window certificate and the meet are combined; if they disagree on a byte the
premise P1 is false and only the window certificate is kept.
"""

from .certify import certify
from .syntax import Invalid, prefix

UNSUPPORTED = ("invalid-prefix", "ended-before-gap")


def first_error(payload, n):
    """Byte offset up to which the observed payload decodes as a valid prefix
    (the damage starts at or before it). None if the whole payload decodes
    without error and yields exactly n bytes."""
    import zlib
    d = zlib.decompressobj(-15)
    out = 0
    for i in range(0, len(payload), 256):
        try:
            out += len(d.decompress(payload[i:i + 256]))
        except zlib.error:
            return i + 256
        if d.eof:
            return None if out == n and not d.unused_data and i + 256 >= len(payload) else i + 256
    return len(payload)


def tiers(rep):
    """Per byte: -1 unknown, else (value, tier) with tier 2 = no assumption, 1 = assumption."""
    v, p, a = rep["values"], rep["prefix"], rep.get("assumption")
    return [None if x < 0 else (x, 2 if (i < p or a is None) else 1) for i, x in enumerate(v)]


def certify_unknown(payload, n, crc, window=None, sector=512, base=0, max_run=1, **kw):
    """`base`: file offset of payload[0] (sectors are aligned in the file)."""
    if window is None:
        e = first_error(payload, n)
        window = (0, len(payload) if e is None else min(e, len(payload)))
    lo, hi = window
    whole = certify(payload[:lo], hi - lo, payload[hi:], n, crc, **kw)
    acc, kept, refuted = None, [], 0
    starts = sorted({max(lo, ((base + x) // sector) * sector - base) for x in range(lo, hi, sector)})
    for x in starts:
        for k in range(1, max_run + 1):
            a, b = x, min(hi, ((base + x) // sector + k) * sector - base)
            if b <= a:
                continue
            rep = certify(payload[:a], b - a, payload[b:], n, crc, **kw)
            route = rep.get("route")
            if route in UNSUPPORTED or (route in ("final", "stored") and rep.get("status") == "empty"):
                refuted += 1
                continue
            t = tiers(rep)
            kept.append((a, b, route))
            if acc is None:
                acc = t
            else:
                acc = [None if (u is None or w is None or u[0] != w[0]) else (u[0], min(u[1], w[1]))
                       for u, w in zip(acc, t)]
    wt = tiers(whole)
    report = {"window": [lo, hi], "hypotheses": len(kept) + refuted, "refuted": refuted,
              "kept": [list(k) for k in kept], "whole_route": whole.get("route")}
    if acc is None:
        report["premise_p1"] = "refuted" if refuted else "no-hypothesis"
        final = wt
    else:
        conflict = any(u is not None and w is not None and u[0] != w[0] for u, w in zip(acc, wt))
        report["premise_p1"] = "contradicted" if conflict else "consistent"
        final = wt if conflict else [u if u is not None and (w is None or u[1] >= w[1]) else w
                                     for u, w in zip(acc, wt)]
    report["values"] = [-1 if u is None else u[0] for u in final]
    report["tier"] = [0 if u is None else u[1] for u in final]
    return report
