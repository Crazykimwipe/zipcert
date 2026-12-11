"""Several erased areas in one DEFLATE stream.

Holes h_1 < ... < h_k split the payload into L (before h_1), middles
M_1..M_{k-1} and R (after h_k). The single-gap certifier applied to the span
[h_1 start, h_k end) is sound but ignores the middles. Here:

* Each middle is parsed from every phase q < 48 with the decoder context in
  force at its start (the open block's tables after h_1; for later middles the
  context at the end of the previous middle), through any block headers it
  contains, until its data runs out. Under "no block boundary in the hole just
  before it" (A1 for that hole) the true phase is among the phases that parse
  without error. Where all surviving phases share a token start (same tables,
  same bit), they decode identically from there on; the outputs, aligned at
  that point, are met. The result is a FRAGMENT: a run of bytes that occurs
  contiguously in every such completion, at an unknown position between the
  prefix and the suffix.
* If the chain of contexts reaches R, the suffix is certified with the context
  at the end of the last middle (certify with open_state), under A1 for each
  hole, instead of A1 for the whole span.
* A1 for the whole span is refuted when some middle admits no phase that
  parses with the open block's tables without ending the block; the span
  certifier then takes its resynchronisation route.

A hole inside a final block, or inside a stored block that extends past it,
needs no assumption.
"""

from . import certify as C
from .certify import MAX_TOKEN_BITS, Chain, certify, find_resync
from .feasibility import open_block_symbols, token_limits
from .syntax import Bits, Invalid, Short, prefix, stored_header, tables, token


def parse_segment(seg, ctx, q, allow_end=True):
    """Parse `seg` from bit q in context ctx.

    ctx: ("tokens", trees, final, tid) or ("raw", count, final): the decoder is
    inside a Huffman block, or `count` bytes of a stored block remain.
    Returns (records, outputs, end_ctx) or None if the bits are invalid.
    records: [(key, out_index)]; outputs: values, -1 where a copy reaches before
    the segment; end_ctx: context after the last complete item, or None when the
    data ends inside a block header. With allow_end=False an end-of-block makes
    the phase invalid (used to test A1 for the whole span)."""
    r = Bits(seg)
    r.pos = q
    out, records = [], []
    # info: tokens of the carried block before its end-of-block ("pre_eob"),
    # whether it ended, and the blocks that start and end in this segment
    info = {"pre_eob": 0, "eob": False, "blocks": [], "end_count": 0, "end_new": False}
    cur = None
    kind = ctx[0]
    trees = tid = None
    final = ctx[2]
    if kind == "tokens":
        trees, tid = ctx[1], ctx[3]
    else:
        take = min(ctx[1], len(seg) - q // 8)
        out.extend(seg[q // 8:q // 8 + take])
        if take < ctx[1]:
            return records, out, ("raw", ctx[1] - take, final), info
        r.pos = (q // 8 + take) * 8
        kind = "header"
    while True:
        if kind == "header":
            hpos = r.pos
            if final:
                return None
            try:
                final, btype = r.take(1), r.take(2)
                if btype == 0:
                    first, length = stored_header(r)
                    if length == 0 and info["blocks"] and info["blocks"][-1]["done"]:
                        info["blocks"][-1]["flushed"] = True
                    records.append((("raw", hpos), len(out)))
                    take = min(length, len(seg) - first)
                    out.extend(seg[first:first + take])
                    cur = None
                    if take < length:
                        return records, out, ("raw", length - take, final), info
                    r.pos = (first + length) * 8
                    continue
                trees = tables(r, btype)
            except Short:
                return records, out, None, info
            except Invalid:
                return None
            tid = ("f", hpos) if btype == 1 else ("h", hpos)
            kind = "tokens"
            cur = {"hpos": hpos, "count": 0, "done": False, "flushed": False}
            info["blocks"].append(cur)
        start = r.pos
        try:
            length, arg = token(r, trees)
        except Short:
            info["end_count"] = cur["count"] if cur else info["pre_eob"]
            info["end_new"] = cur is not None
            return records, out, ("tokens", trees, final, tid), info
        except Invalid:
            return None
        if length == 0:
            if not allow_end:
                return None
            if cur is None:
                info["eob"] = True
            else:
                if cur["count"] == 0 and len(info["blocks"]) > 1 and info["blocks"][-2]["done"]:
                    info["blocks"][-2]["flushed"] = True      # empty block: partial flush
                cur["done"] = True
            cur = cur if cur is not None else {"hpos": None, "count": 0, "done": True, "flushed": False}
            kind = "header"
            continue
        if cur is None and not info["eob"]:
            info["pre_eob"] += 1
        elif cur is not None and not cur["done"]:
            cur["count"] += 1
        records.append(((tid, start), len(out)))   # end-of-block codes are not recorded
        if arg < 0:
            out.append(-1 - arg)
        else:
            for _ in range(length):
                src = len(out) - arg
                out.append(out[src] if src >= 0 else -1)


def fragment(seg, ctx):
    """Meet of the surviving phases of one middle, aligned where they merge.
    Returns dict(values, end_ctx, phases, sync) or None."""
    if ctx[0] == "raw":
        phases = [(0, parse_segment(seg, ctx, 0))]
    else:
        phases = [(q, parse_segment(seg, ctx, q)) for q in range(min(MAX_TOKEN_BITS, len(seg) * 8))]
    phases = [(q, p) for q, p in phases if p is not None]
    if not phases:
        return {"values": [], "end_ctx": None, "phases": 0, "sync": None, "pre_eob": 0}
    common = None
    for _, (records, _, _, _) in phases:
        keys = {k for k, _ in records}
        common = keys if common is None else common & keys
    if len(phases) == 1:
        sync = phases[0][1][0][0][0] if phases[0][1][0] else None
        idx = [0]
    elif not common:
        return {"values": [], "end_ctx": None, "phases": len(phases), "sync": None,
                "pre_eob": min(p[3]["pre_eob"] for _, p in phases)}
    else:
        sync = min(common, key=lambda k: k[1])
        idx = [dict(p[0])[sync] for _, p in phases]
    left = min(idx)
    right = len(phases[0][1][1]) - idx[0]
    acc = None
    for i, (_, (_, out, _, _)) in zip(idx, phases):
        window = out[i - left:i + right]
        acc = window if acc is None else [a if a == b else -1 for a, b in zip(acc, window)]
    ends = {repr(p[2][:1] + p[2][2:]) if p[2] else None for _, p in phases}
    end_ctx = phases[0][1][2] if len(ends) == 1 else None
    infos = [p[3] for _, p in phases]
    sizes = [b["count"] for b in infos[0]["blocks"]
             if b["done"] and not b["flushed"] and b["count"] and sync is not None
             and b["hpos"] is not None and b["hpos"] >= sync[1]]
    return {"values": acc, "end_ctx": end_ctx, "phases": len(phases), "sync": sync, "sync_index": left,
            "pre_eob": min(i["pre_eob"] for i in infos),
            # symbols of the block open at the segment's end, if it began here; None if it may be carried
            "new_min": min((i["end_count"] for i in infos if i["end_new"]), default=None),
            "carried_min": min((i["pre_eob"] for i in infos if not i["end_new"]), default=None),
            "sizes": sizes}


def span_a1_refuted(middles, trees):
    """True when some middle has no phase that parses with the open block's
    tables without an end-of-block: then a block boundary lies in the span."""
    ctx = ("tokens", trees, False, "open")
    for seg in middles:
        if not any(parse_segment(seg, ctx, q, allow_end=False) is not None
                   for q in range(min(MAX_TOKEN_BITS, len(seg) * 8))):
            return True
    return False


def merge_holes(holes):
    out = []
    for a, b in sorted(holes):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def middle_fragments(payload, holes, n):
    """Fragments of the middles; returns (frags, ctx, needs, pre, state)."""
    a = holes[0][0]
    left = payload[:a]
    middles = [payload[holes[i][1]:holes[i + 1][0]] for i in range(len(holes) - 1)]
    try:
        pre, state = prefix(left, n)
    except Invalid:
        pre, state = [], ("invalid",)
    frags = []
    ctx, needs = None, []
    # A1 for each hole is checked like A1 for one erasure: the block open at
    # the hole cannot hold more symbols than the encoder's block limit.
    in_left, sizes_left = open_block_symbols(left, C.A1_FLUSH_AWARE)
    rsizes, rflush = right_block_sizes(payload[holes[-1][1]:])
    sizes = list(sizes_left) + rsizes
    limit = C.block_limit(sizes) if C.A1_MAX_SYMBOLS is not None else None
    flushes = C.A1_NO_FLUSH and (rflush or C.has_flush_marker(left))
    count_before = in_left or 0
    refuted = None
    if state[0] == "huffman":
        ctx = ("tokens", state[3], state[1], "open")
        if not state[1]:
            needs.append(1)
    elif state[0] == "stored" and state[1] + state[2] > a:
        rem = state[1] + state[2] - a
        if rem > holes[0][1] - a:
            ctx = ("raw", rem - (holes[0][1] - a), state[3])
    for i, seg in enumerate(middles):
        if ctx is None:
            break
        f = fragment(seg, ctx)
        f["after_hole"] = i + 1
        if ctx[0] == "tokens" and not ctx[2]:
            max_bits = token_limits(ctx[1])[0] or MAX_TOKEN_BITS
            by_bits = -(-(holes[i][1] - holes[i][0]) * 8 // max_bits)
            bound = count_before + by_bits + f["pre_eob"]
            f["a1_block_symbols_min"] = bound
            unknown = C.A1_STRICT and limit is None
            if (limit is not None and bound > limit) or flushes or unknown:
                f["a1_check"] = ("explicit-flushes" if flushes else
                                 "no-known-block-policy" if unknown else "block-too-long")
                f["values"], f["assumption"] = [], None
                f.pop("end_ctx", None)
                frags.append(f)
                refuted = i + 1
                ctx = None
                break
            options = [x for x in (f.get("new_min"),
                                   None if f.get("carried_min") is None else bound - f["pre_eob"] + f["carried_min"])
                       if x is not None]
            count_before = min(options) if options else 0
        else:
            count_before = f.get("new_min") or 0
        f["assumption"] = None if not needs else "no-block-boundary-in-erasures-%s" % ",".join(map(str, needs))
        frags.append(f)
        ctx = f.pop("end_ctx")
        hole = holes[i + 1][1] - holes[i + 1][0]
        if ctx is not None and ctx[0] == "raw":
            ctx = ("raw", ctx[1] - hole, ctx[2]) if ctx[1] > hole else None
        elif ctx is not None and not ctx[2]:
            needs.append(i + 2)
        if f["sync"] is None and f["phases"] != 1:
            ctx = None
    return frags, ctx, needs, pre, state, {"limit": limit, "sizes_left": sizes_left,
                                           "count_before": count_before, "refuted_hole": refuted}


def right_block_sizes(right):
    """Symbol counts of the complete non-final Huffman blocks after the
    earliest dynamic resynchronisation point of `right` (flush-ended blocks
    left out), as evidence of the encoder's block policy."""
    chain = Chain(right)
    x, _ = find_resync(chain, 1 << 40, 0, True)
    if x is None:
        return [], False
    out = []
    for item in chain.tail_memo.values():
        if item and item[1] != -1 and item[0] and item[0][0][0] == "tok":
            nxt = chain.tail_memo.get(item[1])
            if C.A1_FLUSH_AWARE and nxt and (not nxt[0] or (len(nxt[0]) == 1 and nxt[0][0][0] == "raw"
                                                            and nxt[0][0][2] == 0)):
                continue
            out.append(len(item[0]))
    return out, C.chain_has_flush(chain)


def certify_multi(payload, holes, n, crc=None, **kw):
    """holes: sorted disjoint (start, end) byte ranges of the payload."""
    a, b = holes[0][0], holes[-1][1]
    left, right = payload[:a], payload[b:]
    middles = [payload[holes[i][1]:holes[i + 1][0]] for i in range(len(holes) - 1)]
    frags, ctx, needs, pre, state, a1 = middle_fragments(payload, holes, n)
    notes = {}
    report = None
    if ctx is not None and ctx[0] == "tokens" and middles and state[0] == "huffman":
        open_state = {"pre": pre, "trees": ctx[1], "final": ctx[2], "in_left": a1["count_before"],
                      "sizes": a1["sizes_left"]}
        report = certify(left, holes[-1][1] - holes[-1][0], right, n, crc, open_state=open_state, **kw)
        report["route"] = "chain-" + report["route"]
        if report["route"] != "chain-final" and report.get("a1_check") is not None or report["route"] == "chain-resync":
            # The suffix does not parse in the context the fragments imply:
            # "no boundary in any erasure" is refuted as a whole, so some
            # fragment's assumption may be false. Withdraw those that rely on one.
            for f in frags:
                if f.get("assumption") and f.get("values"):
                    f["values"], f["withdrawn"] = [], "joint-assumption-refuted"
        if report.get("assumption") in (None, "no-block-boundary-in-erasure"):
            # resynchronisation does not depend on the context; the other routes do
            report["assumption"] = ("no-block-boundary-in-erasures-%s" % ",".join(map(str, needs))
                                    if needs else None)
    if report is None:
        refuted = state[0] == "huffman" and not state[1] and middles and (
            a1["refuted_hole"] is not None or span_a1_refuted(middles, state[3]))
        report = certify(left, b - a, right, n, crc, a1_refuted=refuted, **kw)
        if refuted:
            notes["span_a1"] = "refuted-by-middle"
    report["fragments"] = frags
    report.update(notes)
    return report
