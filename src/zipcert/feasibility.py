"""A necessary condition for a token phase after an erasure.

Setting. Parsing `left` stops inside a token of an open Huffman block (the
"cut token"); its first k bits are known. Under H1 (no block boundary inside
the erasure), or when the open block is final, every completion fills the
bits from the cut token's start to the phase q of `right` with tokens of that
block and no end-of-block code. That region has exactly B = k + 8*gap + q bits
and produces exactly L = s - p output bytes, where s is the output position
at which the parse of `right` from q starts. Its tokens fall into four parts:

  T0      the cut token: agrees with the k known bits and needs more;
          its distance is at most p (the output so far);
  middle  any tokens, exactly M bits;
  T       the token that contains the first bit of `right`, if one starts
          before it: its last t bits are right[0:t] (t = 0: no such token);
  D       the tokens wholly inside right[t:q], determined by the bits.

`PhaseFilter.feasible(q, s)` checks that some choice of T0, t, T and M makes
the bit count and the output count meet, using the exact set of output counts
of middle sequences of each length. Every constraint used is implied by the
decoder's own rules, so a phase rejected here has no completion at all and
can be dropped from the intersection without losing soundness. A token of the
middle or T is emitted before output position s, so its distance is at most s
(with DIST_BOUND; otherwise at most n, which only enlarges the sets). The
bound s matters: with n, distance codes that cannot occur so early give the
middle cheaper tokens than it has, and the k=4 exhaustive ground truth showed
phases kept for that reason only (t15/exhaust4.jsonl).
"""

from .syntax import DBASE, LBASE, Bits, Invalid, Short, emit, stored_header, tables, token

MAX_TOKEN_BITS = 48
DIST_BOUND = True  # bound middle and T distances by the phase's output start s, not n


def codes_of(alpha):
    """symbol -> (bit-reversed code, width) for a decoding table."""
    _, table = alpha
    out = {}
    for idx, item in enumerate(table):
        if item is not None and idx < (1 << item[1]):
            out[item[0]] = (idx, item[1])
    return out


def bits_of(value, width):
    return [(value >> k) & 1 for k in range(width)]


def bit_list(data):
    return [(b >> k) & 1 for b in data for k in range(8)]


def len_extra(sym):
    i = sym - 257
    return 0 if i == 28 else max(0, i // 4 - 1)


def len_range(sym):
    """Lengths the decoder model accepts for a length symbol (284 + 31 = 258 included)."""
    i = sym - 257
    return LBASE[i], LBASE[i] + (1 << len_extra(sym)) - 1


def dist_extra(j):
    return max(0, j // 2 - 1)


def locate(left, n):
    """(bit where the cut token starts, its block's trees, final flag, prefix output) or None."""
    r, out = Bits(left), bytearray()
    try:
        while True:
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, m = stored_header(r)
                if start + m > len(left):
                    return None
                out.extend(left[start:start + m])
                r.pos = (start + m) * 8
            else:
                trees = tables(r, kind)
                while True:
                    at = r.pos
                    try:
                        length, arg = token(r, trees)
                    except Short:
                        return at, trees, final, bytes(out)
                    if not length:
                        break
                    emit(out, length, arg, n)
            if final:
                return None
    except (Short, Invalid):
        return None


def _agrees(bits, known, offset=0):
    for i, b in enumerate(bits):
        j = offset + i
        if 0 <= j < len(known) and known[j] != b:
            return False
    return True


def _fixed(width, at, known):
    """(mask, value) of the bits of a field at position `at` that fall inside `known`."""
    mask = val = 0
    for b in range(width):
        j = at + b
        if 0 <= j < len(known):
            mask |= 1 << b
            val |= known[j] << b
    return mask, val


def start_options(K, lit, dist, avail):
    """{(cost, output length): bits} for cut tokens that agree with K and need more bits."""
    k, opts = len(K), {}
    for sym, (rev, w) in lit.items():
        cb = bits_of(rev, w)
        if not _agrees(cb, K):
            continue
        if sym < 256:
            if w > k:
                opts.setdefault((w, 1), cb)
            continue
        if sym == 256 or sym > 285:
            continue
        e = len_extra(sym)
        lo, hi = len_range(sym)
        mask, val = _fixed(e, w, K)
        for v in range(1 << e):
            if (v & mask) != val or lo + v > hi:
                continue
            head = cb + bits_of(v, e)
            for j, (revj, wj) in dist.items():
                if j >= 30:
                    continue
                dj = head + bits_of(revj, wj)
                if not _agrees(dj, K):
                    continue
                ej = dist_extra(j)
                _, v2 = _fixed(ej, len(dj), K)
                if DBASE[j] + v2 > avail:      # smallest distance this token can have
                    continue
                full = dj + bits_of(v2, ej)
                if len(full) > k:
                    opts.setdefault((len(full), lo + v), full)
    return opts


def end_options(S, lit, dist, avail):
    """[(cost, {output length: bits})] for tokens that end with S and start before it."""
    t, out = len(S), []
    for sym, (rev, w) in lit.items():
        cb = bits_of(rev, w)
        if sym < 256:
            if w > t and cb[w - t:] == S:
                out.append((w, {1: cb}))
            continue
        if sym == 256 or sym > 285:
            continue
        e = len_extra(sym)
        lo, hi = len_range(sym)
        for j, (revj, wj) in dist.items():
            if j >= 30:
                continue
            ej = dist_extra(j)
            c = w + e + wj + ej
            if c <= t:
                continue
            off = t - c
            if not _agrees(cb, S, off) or not _agrees(bits_of(revj, wj), S, off + w + e):
                continue
            m1, v1 = _fixed(e, off + w, S)
            _, v2 = _fixed(ej, off + w + e + wj, S)
            if DBASE[j] + v2 > avail:
                continue
            ems = {}
            for v in range(1 << e):
                if (v & m1) == v1 and lo + v <= hi:
                    ems[lo + v] = cb + bits_of(v, e) + bits_of(revj, wj) + bits_of(v2, ej)
            if ems:
                out.append((c, ems))
    return out


def middle_classes(lit, dist, avail):
    """cost -> [(lo, hi, kind, payload)]: every token of the block except end-of-block."""
    by_cost, widths, best = {}, {}, {}
    for sym, (rev, w) in lit.items():
        if sym < 256:
            widths.setdefault(w, []).append(sym)
    for w, syms in widths.items():
        by_cost.setdefault(w, []).append((1, 1, "lit", sorted(syms)))
    for sym, (rev, w) in lit.items():
        if not 257 <= sym <= 285:
            continue
        lo, hi = len_range(sym)
        for j, (revj, wj) in dist.items():
            if j >= 30 or DBASE[j] > avail:
                continue
            key = (w + len_extra(sym) + wj + dist_extra(j), lo, hi)
            if key not in best or DBASE[j] < DBASE[best[key][1]]:
                best[key] = (sym, j)
    for (c, lo, hi), payload in best.items():
        by_cost.setdefault(c, []).append((lo, hi, "match", payload))
    return by_cost


def merge(iv):
    iv.sort()
    out = []
    for a, z in iv:
        if out and a <= out[-1][1] + 1:
            if z > out[-1][1]:
                out[-1] = (out[-1][0], z)
        else:
            out.append((a, z))
    return out


def reach_table(by_cost, max_bits, cap):
    """R[b]: output counts (merged intervals) of token sequences of exactly b bits."""
    unions = {c: merge([(lo, hi) for lo, hi, _, _ in v]) for c, v in by_cost.items()}
    R = [None] * (max_bits + 1)
    pending = [[] for _ in range(max_bits + 1)]
    pending[0] = [(0, 0)]
    for b in range(max_bits + 1):
        if not pending[b]:
            continue
        R[b] = merge(pending[b])
        pending[b] = None
        for c, U in unions.items():
            nb = b + c
            if nb > max_bits:
                continue
            acc = pending[nb]
            for a, z in R[b]:
                for lo, hi in U:
                    if a + lo <= cap:
                        acc.append((a + lo, min(cap, z + hi)))
            if len(acc) > 256:
                pending[nb] = merge(acc)
    return R


def member(iv, x):
    return iv is not None and any(a <= x <= z for a, z in iv)


class PhaseFilter:
    """Decide whether phase q (with output start s) admits any completion."""

    def __init__(self, left, gap, right, n, chain, tree_id="open"):
        loc = locate(left, n)
        self.ok = loc is not None
        if not self.ok:
            return
        b0, trees, _, pre = loc
        self.p = len(pre)
        self.lit, self.dist = codes_of(trees[0]), codes_of(trees[1])
        self.K = bit_list(left)[b0:]
        self.gapbits = 8 * gap
        self.right_bits = bit_list(right[:MAX_TOKEN_BITS // 8 + 1])
        self.chain, self.tid, self.n = chain, tree_id, n
        self.max_mid = len(self.K) + self.gapbits + MAX_TOKEN_BITS
        self.starts = sorted(start_options(self.K, self.lit, self.dist, self.p), key=lambda ce: -ce[0])
        self.start_bits = None
        self._tabs = {}

    def _tab(self, s):
        """Middle reach table and end options for tokens emitted before output s."""
        avail = min(s, self.n) if DIST_BOUND else self.n
        key = sum(1 for b in DBASE[:30] if b <= avail)  # the distance codes allowed
        tab = self._tabs.get(key)
        if tab is None:
            tab = self._tabs[key] = {"avail": avail, "by_cost": middle_classes(self.lit, self.dist, avail),
                                     "R": None, "ends": {}}
        return tab

    def _R(self, tab):
        if tab["R"] is None:
            tab["R"] = reach_table(tab["by_cost"], self.max_mid, self.n)
        return tab["R"]

    def _ends(self, tab, t):
        if t not in tab["ends"]:
            tab["ends"][t] = end_options(self.right_bits[:t], self.lit, self.dist, tab["avail"])
        return tab["ends"][t]

    def _tail(self, t, q):
        """Output of the tokens wholly inside right[t:q], or None if they do not end at q."""
        pos, et = t, 0
        while pos < q:
            res = self.chain._tok(self.tid, pos)
            if res is None or res[0] == "eob":
                return None
            pos, et = res[0], et + res[1]
        return et if pos == q else None

    def structure(self, q, s):
        """First (t, T cost, T length, T0 cost, T0 length, M, E) that fits, or None."""
        B = len(self.K) + self.gapbits + q
        L = s - self.p
        if L < 0:
            return None
        tab = self._tab(s)
        R = self._R(tab)
        for t in range(0, min(q, MAX_TOKEN_BITS - 1) + 1):
            et = self._tail(t, q)
            if et is None:
                continue
            ends = [(0, {0: []})] if t == 0 else self._ends(tab, t)
            for cT, ems in ends:
                for c0, e0 in self.starts:
                    M = B - c0 - cT - (q - t)
                    if M < 0 or M > self.max_mid:
                        continue
                    for xT in ems:
                        E = L - e0 - et - xT
                        if E >= 0 and member(R[M], E):
                            return t, cT, xT, c0, e0, M, E
        return None

    def edge_options(self, q, s):
        """Every t for which phase q (output start s) has a structure, with the
        tokens that right[t:q] parses into: [(t, tokens)]. The true completion's
        t is among them (Proposition 5), so its output is described by one of
        the expansions that place these tokens just before the phase."""
        out = []
        B = len(self.K) + self.gapbits + q
        L = s - self.p
        if L < 0:
            return out
        tab = self._tab(s)
        R = self._R(tab)
        for t in range(0, min(q, MAX_TOKEN_BITS - 1) + 1):
            toks, pos, et = [], t, 0
            while pos < q:
                res = self.chain._tok(self.tid, pos)
                if res is None or res[0] == "eob":
                    break
                toks.append(("tok", res[1], res[2]))
                pos, et = res[0], et + res[1]
            if pos != q:
                continue
            ends = [(0, {0: []})] if t == 0 else self._ends(tab, t)
            fits = any(
                0 <= B - c0 - cT - (q - t) <= self.max_mid
                and L - e0 - et - xT >= 0
                and member(R[B - c0 - cT - (q - t)], L - e0 - et - xT)
                for cT, ems in ends for c0, e0 in self.starts for xT in ems)
            if fits:
                out.append((t, toks))
        return out

    def feasible(self, q, s):
        return (not self.ok) or self.structure(q, s) is not None


def cut_token_bytes(left, n, limit=1 << 16):
    """Leading output bytes of the cut token that every decoding agrees on.

    The token that starts at the cut position b0 is one of the codes of the
    open block that agree with the known bits K = left[b0:]. If every such
    decoding (literal, or length and distance with every consistent extra
    value) yields the same first c bytes, those bytes are determined. When the
    block is not final and the end-of-block code also agrees with K, the
    token might end the block, so nothing is returned (that case is H2).
    Returns (bytes, prefix length p) or (b"", p). Enumeration stops early as
    soon as two decodings disagree on the first byte, or after `limit` cases.
    """
    loc = locate(left, n)
    if loc is None:
        return b"", None
    b0, trees, final, pre = loc
    p, K = len(pre), bit_list(left)[b0:]
    lit, dist = codes_of(trees[0]), codes_of(trees[1])
    common, seen = None, 0

    def meet(out):
        nonlocal common
        if common is None:
            common = bytearray(out)
        else:
            k = 0
            while k < len(common) and k < len(out) and common[k] == out[k]:
                k += 1
            del common[k:]
        return len(common) > 0

    for sym, (rev, w) in sorted(lit.items()):
        cb = bits_of(rev, w)
        if not _agrees(cb, K):
            continue
        if sym == 256:
            if not final:
                return b"", p
            continue                        # final block: the stream cannot end here
        if sym < 256:
            if w > len(K) and not meet(bytes([sym])):
                return b"", p
            continue
        if sym > 285:
            continue
        e = len_extra(sym)
        lo, hi = len_range(sym)
        for v in range(1 << e):
            head = cb + bits_of(v, e)
            if not _agrees(head, K) or lo + v > hi:
                continue
            for j, (revj, wj) in dist.items():
                if j >= 30:
                    continue
                dj = head + bits_of(revj, wj)
                if not _agrees(dj, K):
                    continue
                ej = dist_extra(j)
                for x in range(1 << ej):
                    full = dj + bits_of(x, ej)
                    d = DBASE[j] + x
                    if d > p or not _agrees(full, K) or len(full) <= len(K):
                        continue
                    seen += 1
                    if seen > limit:
                        return b"", p
                    out = bytearray()
                    for i in range(lo + v):
                        out.append(pre[p - d + i] if i < d else out[i - d])
                    if not meet(out):
                        return b"", p
    return bytes(common or b""), p


def cut_token_values(left, n, limit=1 << 16):
    """Per-position meet of every decoding of the cut token (see cut_token_bytes).

    cut_token_bytes keeps only the common leading run; here output position
    p + i is determined when every decoding emits at least i + 1 bytes and all
    agree at i (decodings may differ in distance but share bytes further on).
    Returns (values with -1 for undetermined, p) or ([], p); [] when the cut
    token might end a non-final block, when no decoding needs erased bits, or
    after `limit` decodings.
    """
    loc = locate(left, n)
    if loc is None:
        return [], None
    b0, trees, final, pre = loc
    p, K = len(pre), bit_list(left)[b0:]
    lit, dist = codes_of(trees[0]), codes_of(trees[1])
    acc, seen = None, 0

    def meet(out):
        nonlocal acc
        if acc is None:
            acc = list(out)
            return
        del acc[len(out):]
        for i, b in enumerate(acc):
            if b != out[i]:
                acc[i] = -1

    for sym, (rev, w) in sorted(lit.items()):
        cb = bits_of(rev, w)
        if not _agrees(cb, K):
            continue
        if sym == 256:
            if not final:
                return [], p
            continue
        if sym < 256:
            if w > len(K):
                meet(bytes([sym]))
            continue
        if sym > 285:
            continue
        e = len_extra(sym)
        lo, hi = len_range(sym)
        for v in range(1 << e):
            head = cb + bits_of(v, e)
            if not _agrees(head, K) or lo + v > hi:
                continue
            for j, (revj, wj) in dist.items():
                if j >= 30:
                    continue
                dj = head + bits_of(revj, wj)
                if not _agrees(dj, K):
                    continue
                ej = dist_extra(j)
                for x in range(1 << ej):
                    full = dj + bits_of(x, ej)
                    d = DBASE[j] + x
                    if d > p or not _agrees(full, K) or len(full) <= len(K):
                        continue
                    seen += 1
                    if seen > limit:
                        return [], p
                    out = bytearray()
                    for i in range(lo + v):
                        out.append(pre[p - d + i] if i < d else out[i - d])
                    meet(out)
    if acc is None or p + len(acc) > n:
        return [], p
    return acc, p


def open_block_symbols(left, flush_aware=True):
    """(symbols already decoded in the block open where `left` ends,
        symbol counts of the complete non-final Huffman blocks in `left`).

    With flush_aware, a block followed by an explicit-flush marker (an empty
    stored block: Z_SYNC_FLUSH / Z_FULL_FLUSH; an empty fixed block:
    Z_PARTIAL_FLUSH) is left out: it ended because the caller flushed, not by
    the encoder's block policy. Empty blocks are never counted."""
    r, count, sizes = Bits(left), 0, []
    last = None          # index in sizes of the block just completed
    try:
        while True:
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, m = stored_header(r)
                r.pos = (start + m) * 8
                if flush_aware and m == 0 and last is not None:
                    sizes.pop(last)
                last, count = None, 0
                continue
            trees, count = tables(r, kind), 0
            while True:
                length, _ = token(r, trees)
                if not length:
                    break
                count += 1
            if flush_aware and count == 0 and last is not None:
                sizes.pop(last)
            last = None
            if not final and count:
                sizes.append(count)
                last = len(sizes) - 1
    except (Short, Invalid):
        return count, sizes
    return None, sizes


def has_flush_marker(left):
    """True if `left` shows an explicit flush: a block followed by an empty
    stored block (sync/full flush) or an empty fixed block (partial flush)."""
    r, prev = Bits(left), False
    try:
        while True:
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, m = stored_header(r)
                if m == 0 and prev:
                    return True
                r.pos = (start + m) * 8
                prev = False
                continue
            trees, count = tables(r, kind), 0
            while True:
                length, _ = token(r, trees)
                if not length:
                    break
                count += 1
            if count == 0 and prev:
                return True
            prev = True
    except (Short, Invalid):
        return False
    return False


def chain_has_flush(chain):
    """True if a parsed block chain of `right` contains an explicit-flush marker."""
    for item in chain.tail_memo.values():
        if item and item[1] != -1 and item[0] and item[0][0][0] == "tok":
            nxt = chain.tail_memo.get(item[1])
            if nxt and (not nxt[0] or (len(nxt[0]) == 1 and nxt[0][0][0] == "raw" and nxt[0][0][2] == 0)):
                return True
    return False


def token_limits(trees):
    """(most bits one token of these tables can take, most bytes it can emit).

    Only symbols with a code count; end-of-block is excluded. (0, 0) if none.
    """
    lit, dist = trees
    lc = codes_of(lit)
    dc = codes_of(dist) if dist is not None else {}
    lit_widths = [w for s, (_, w) in lc.items() if s < 256]
    lens = [(s, w) for s, (_, w) in lc.items() if 257 <= s <= 285]
    dmax = max((w + dist_extra(j) for j, (_, w) in dc.items() if j < 30), default=None)
    bits = max(lit_widths, default=0)
    emit = 1 if lit_widths else 0
    if lens and dmax is not None:
        bits = max(bits, max(w + len_extra(s) for s, w in lens) + dmax)
        emit = max(emit, max(len_range(s)[1] for s, _ in lens))
    return bits, emit
