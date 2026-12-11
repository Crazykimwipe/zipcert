"""Certificates without the expanded length: the suffix anchored to the end.

When the container records no expanded length (PDF FlateDecode streams), or
its length field cannot be trusted, the output position at which the suffix
starts is unknown. The prefix is still certified at absolute offsets. Each
kept phase determines the suffix output relative to the END of the stream:
literals and copies whose source lies inside the suffix give known values,
copies that reach before the suffix give unknown values. A byte at distance
j from the end is certified when every kept phase gives it the same value.

Soundness: every completion (of any expanded length) that satisfies the
route's assumption has its phase among the kept ones (Lemma 1 and the
deterministic parse of `right`, exactly as in certify), and its last bytes
are the expansion of that phase's tokens, in which a copy reaching before
the suffix reads some byte we do not claim. So a certified end-anchored byte
equals the completion's byte at the same distance from its end.
"""

from . import certify as C
from .certify import Chain, MAX_TOKEN_BITS, a1_block_check, find_resync
from .syntax import Invalid, prefix

UNBOUNDED = 1 << 40


def suffix_values(toks, right):
    """Values of the suffix output, -1 where a copy reaches before the suffix."""
    out = []
    for t in toks:
        if t[0] == "raw":
            out.extend(right[t[1]:t[1] + t[2]])
            continue
        length, arg = t[1], t[2]
        if arg < 0:
            out.append(-1 - arg)
            continue
        for _ in range(length):
            src = len(out) - arg
            out.append(out[src] if src >= 0 else -1)
    return out


def certify_floating(left, gap, right):
    """Report with 'values' for the absolute prefix and 'tail' for the last
    len(tail) bytes of the stream (tail[k] is the byte len(tail)-k from the
    end, -1 if not certified)."""
    try:
        pre, state = prefix(left, UNBOUNDED)
    except Invalid:
        pre, state = [], ("invalid",)
    report = {"prefix": len(pre), "values": list(pre), "tail": [], "assumption": None}
    if state[0] not in ("huffman", "stored"):
        report["route"] = "unsupported:" + state[0]
        return report
    chain = Chain(right)
    candidates = []
    if state[0] == "stored":
        start, length, final = state[1], state[2], state[3]
        k = start + length - len(left) - gap
        if k < 0:
            report["route"] = "stored-ends-in-gap"
            return report
        report["route"], report["assumption"] = "stored", None
        tail = ([] if k == len(right) else None) if final else (chain.blocks_from(k * 8) if k < len(right) else None)
        if k <= len(right) and tail is not None:
            candidates.append([("raw", 0, k)] + tail)
    else:
        _, final, _, trees = state
        chain.trees["open"] = trees
        report["route"] = "final" if final else "open-block"
        report["assumption"] = None if final else "no-block-boundary-in-erasure"
        phases = []
        for q in range(min(MAX_TOKEN_BITS, len(right) * 8)):
            toks = chain.from_phase("open", q, final)
            if toks is not None:
                phases.append((q, toks))
        if not final and phases and C.A1_MAX_SYMBOLS is not None:
            limit, bound = a1_block_check(left, gap, chain, phases)
            report["a1_block_limit"], report["a1_block_symbols_min"] = limit, bound
            if limit is not None and bound > limit:
                report["a1_check"] = "block-too-long"
                phases = []
            elif C.A1_NO_FLUSH and (C.has_flush_marker(left) or C.chain_has_flush(chain)):
                report["a1_check"] = "explicit-flushes"
                phases = []
            elif C.A1_STRICT and limit is None:
                report["a1_check"] = "no-known-block-policy"
                phases = []
        candidates = [toks for _, toks in phases]
        if not candidates and not final:
            # A1 refuted: a block boundary lies in the erasure (A2', as in certify).
            x, toks = find_resync(chain, UNBOUNDED, C.RESYNC_MIN_BITS, C.RESYNC_REQUIRE_DYNAMIC)
            report["route"], report["assumption"] = "resync", "earliest-dynamic-resync"
            if x is not None:
                report["resync_bit"] = x
                candidates = [toks]
    tails = [suffix_values(toks, right) for toks in candidates]
    report["phases"] = len(tails)
    if not tails:
        return report
    width = min(len(t) for t in tails)
    tail = tails[0][len(tails[0]) - width:]
    for t in tails[1:]:
        t = t[len(t) - width:]
        tail = [a if a == b else -1 for a, b in zip(tail, t)]
    report["tail"] = tail
    return report
