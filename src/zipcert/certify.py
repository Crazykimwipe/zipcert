"""Certify expanded bytes after one known erasure in a raw DEFLATE stream.

Model. The observation is (left, gap length, right, expanded size n, optional
CRC-32). A completion is any gap content g such that left+g+right is a valid
raw DEFLATE stream whose final block ends in the last byte and which expands
to n bytes (with the given CRC, when present).

Hypotheses about the decoder state at the first bit of `right`:

* H1 (no block boundary inside the erasure): the block that is open at the
  start of the gap is still open at its end, so `right` begins inside that
  block at an unknown token phase q in [0, 48). The block's code tables are
  known from `left`, and parsing `right` from q is deterministic, including
  any later block headers that lie wholly in `right`.
* H2 (a block boundary inside the erasure): some later block begins inside
  the gap. Its code tables are unknown.

If the open block is final, or the gap lies inside a stored block whose end
is in `right`, H2 is impossible and certification is unconditional. Otherwise
the certificate is conditional on H1 and says so (`assumption`).
"""

from .crc_projection import project
from .feasibility import (codes_of, PhaseFilter, chain_has_flush, cut_token_bytes, cut_token_values, has_flush_marker,
                          open_block_symbols, token_limits)
from .syntax import Bits, Invalid, Short, emit, prefix, stored_header, tables, token

MAX_TOKEN_BITS = 48
RESYNC_MIN_BITS = 0
RESYNC_REQUIRE_DYNAMIC = True  # A2': see find_resync and STATE.md (S7)
PRUNE = False  # drop token phases that admit no completion (feasibility.PhaseFilter)
CUT_TOKEN = False  # certify the leading bytes every decoding of the cut token agrees on
CUT_VALUES = True  # with cut_token: also each later byte of the cut token all decodings agree on
# zlib never writes more than lit_bufsize - 1 symbols in one block (32767 at
# memLevel 9). If A1 would need a longer block, A1 is not used (None: no check).
A1_MAX_SYMBOLS = 32767
A1_FLUSH_AWARE = True   # blocks ended by an explicit flush do not count for the limit
A1_NO_FLUSH = True      # no A1 in streams that show explicit flushes
A1_STRICT = False       # A1 only where a known block policy is seen (and so checked)
# zlib ends every non-final block at exactly S = 2^(memLevel+6) - 1 symbols. Where
# the visible blocks show that policy, a block open at the erasure that could
# not reach S symbols inside it cannot end there, so A1 follows from the policy,
# which is then named in the certificate instead of A1. (Also requiring each
# phase's implied symbol count to fit its bits and bytes added no certified byte
# on the corpus, t14/count2.jsonl, beyond the phase filter, and was dropped.)
BLOCK_COUNT = True
# With no policy-ended block visible, the bare assumption "zlib at some memLevel
# 1..9 (S = 2^(memLevel+6) - 1), no flush" can still imply A1: if no such S lets
# the open block end inside the erasure, the certificate names
# "zlib-block-policy-any". A container may instead pass the sizes it vouches for
# (policy_sizes, e.g. from sibling members recompressed exactly), named
# "zlib-block-policy-given". (Not applied when a visible block refutes zlib.)
BLOCK_ANY_ZLIB = True
ZLIB_SIZES = tuple((1 << (m + 6)) - 1 for m in range(1, 10))
# Make the tokens that right[t:q] parses into explicit for every structure t of
# a kept phase (feasibility.PhaseFilter.edge_options) and meet over them.
EDGE = False


class Chain:
    """Deterministic parse from one bit position of `right` to its end."""

    def __init__(self, right):
        self.right = right
        self.reader = Bits(right)
        self.memo = {}        # (tree_id, pos) -> (next_pos, length, arg) | 'eob' | None
        self.tail_memo = {}   # header bit position -> (emitted, tokens) | None
        self.trees = {}

    def _tok(self, tid, pos):
        key = (tid, pos)
        if key in self.memo:
            return self.memo[key]
        r = self.reader
        r.pos = pos
        try:
            length, arg = token(r, self.trees[tid])
            res = ("eob", r.pos) if length == 0 else (r.pos, length, arg)
        except (Short, Invalid):
            res = None
        self.memo[key] = res
        return res

    def _block(self, pos):
        """Parse one block whose header starts at `pos`: (tokens, after, final) or None."""
        r = self.reader
        r.pos = pos
        try:
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                first, n = stored_header(r)
                if first + n > len(self.right):
                    return None
                return [("raw", first, n)], (first + n) * 8, final
            trees = tables(r, kind)
        except (Short, Invalid):
            return None
        tid = "fixed" if kind == 1 else ("h", pos)   # fixed-code chains share one memo
        self.trees[tid] = trees
        toks, after = self.run_block(tid, r.pos)
        return None if toks is None else (toks, after, final)

    def blocks_from(self, pos):
        """Parse whole blocks from a header at `pos` to the end. Token list or None."""
        # tail_memo[pos] = None (invalid) | (tokens, next header pos or -1 for end)
        path, cur = [], pos
        while cur != -1 and cur not in self.tail_memo:
            res = self._block(cur)
            if res is None:
                self.tail_memo[cur] = None
                break
            toks, after, final = res
            if final:
                ok = (after + 7) // 8 == len(self.right)
                self.tail_memo[cur] = (toks, -1) if ok else None
                break
            self.tail_memo[cur] = (toks, after)
            path.append(cur)
            cur = after
        # validity propagates backwards along the walked path
        out, cur = [], pos
        while cur != -1:
            item = self.tail_memo.get(cur)
            if item is None:
                for hp in path:
                    self.tail_memo[hp] = None
                return None
            out.extend(item[0])
            cur = item[1]
        return out

    def run_block(self, tid, pos):
        toks = []
        while True:
            res = self._tok(tid, pos)
            if res is None:
                return None, None
            if res[0] == "eob":
                return toks, res[1]
            nxt, length, arg = res
            toks.append(("tok", length, arg))
            pos = nxt

    def from_phase(self, tid, pos, final):
        toks, after = self.run_block(tid, pos)
        if toks is None:
            return None
        if final:
            return toks if (after + 7) // 8 == len(self.right) else None
        rest = self.blocks_from(after)
        return None if rest is None else toks + rest


def emitted(toks):
    return sum(t[2] if t[0] == "raw" else t[1] for t in toks)


def expand(pre, s, toks, right, n):
    """Values for [0,n): known prefix, aliases 256+i for unknown [p,s), suffix from toks."""
    p = len(pre)
    out = list(pre) + list(range(256 + p, 256 + s))
    for t in toks:
        if t[0] == "raw":
            out.extend(right[t[1]:t[1] + t[2]])
        else:
            emit(out, t[1], t[2], n)
    if len(out) != n:
        raise AssertionError("length bookkeeping")
    return out


def meet(acc, values, start):
    if acc is None:
        return values
    for i in range(start, len(acc)):
        if acc[i] != values[i]:
            acc[i] = -1
    return acc


def crc_constrain(values, p, s, crc):
    """Apply the CRC to one candidate. Returns values with resolved roots, or None if inconsistent."""
    if crc is None:
        return [v if v < 256 else -1 for v in values]
    roots = s - p
    used = bytearray(roots)
    for v in values[s:]:
        if v >= 256:
            used[v - 256 - p] = 1
    first = used.find(bytes(4))
    if roots >= 8 and first >= 0 and used.find(bytes(4), first + 4) >= 0:
        return [v if v < 256 else -1 for v in values]
    reduced = [v if v < 256 else v - p for v in values]
    out, _, _ = project(reduced, roots, crc)
    return out


def certify(left, gap, right, n, crc=None, resync=True, resync_min_bits=RESYNC_MIN_BITS,
            resync_require_dynamic=RESYNC_REQUIRE_DYNAMIC, prune=None, cut_token=None, edge=None,
            open_state=None, a1_refuted=False, symbolic=None, policy_sizes=None):
    """open_state (used for several holes, see multigap): dict(pre, trees, final,
    in_left, sizes) giving the certified prefix and the Huffman block open at
    the start of the gap, instead of decoding them from `left`. a1_refuted:
    a block boundary is known to lie in the gap. symbolic: a list that receives
    (phase, start, values) for every completion shape kept, with values < 256
    known bytes and 256 + i standing for erased output byte i."""
    pre, state = [], ("invalid",)
    pf, variants = None, None
    if open_state is not None:
        pre, state = list(open_state["pre"]), ("huffman", open_state["final"], None, open_state["trees"])
        prune = cut_token = edge = False
    else:
        try:
            pre, state = prefix(left, n)
        except Invalid:
            pass
    cut_vals = None
    if state[0] == "huffman" and (CUT_TOKEN if cut_token is None else cut_token):
        if CUT_VALUES:
            vals_, p0_ = cut_token_values(left, n)
            if vals_ and p0_ == len(pre):
                cut_vals = (vals_, p0_)
        extra, p0 = cut_token_bytes(left, n)
        if extra and p0 == len(pre) and len(pre) + len(extra) <= n:
            pre = bytearray(pre) + extra
    p = len(pre)
    report = {"prefix": p, "size": n}
    chain = Chain(right)
    candidates = []
    if state[0] == "huffman":
        _, final, kind, trees = state
        chain.trees["open"] = trees
        report["assumption"] = None if final else "no-block-boundary-in-erasure"
        report["route"] = "final" if final else "open-block"
        for q in range(min(MAX_TOKEN_BITS, len(right) * 8)):
            toks = chain.from_phase("open", q, final)
            if toks is not None:
                candidates.append((q, toks))
        if not final and candidates and A1_MAX_SYMBOLS is not None:
            # Under A1 the open block holds its symbols in `left`, at least one
            # token per 48 erased bits, and the symbols up to its end-of-block
            # in `right` (fewest over the phases).
            info = {}
            limit, bound = a1_block_check(left, gap, chain, candidates,
                                          lambda toks: n - emitted(toks) - len(pre),
                                          *((open_state["in_left"], open_state["sizes"]) if open_state else ()),
                                          info=info)
            report["a1_block_limit"] = limit
            report["a1_block_symbols_min"] = bound
            if limit is not None and bound > limit:
                report["a1_check"] = "block-too-long"
                candidates = []
            elif A1_NO_FLUSH and (has_flush_marker(left) or chain_has_flush(chain)):
                # A block that ends by an explicit flush can end at any length,
                # so a flush inside the erasure is invisible to the check.
                report["a1_check"] = "explicit-flushes"
                candidates = []
            elif A1_STRICT and limit is None:
                # Strict mode: with no recognised block policy the check above
                # could not catch a boundary in the erasure, so A1 is not used.
                report["a1_check"] = "no-known-block-policy"
                candidates = []
            if candidates and BLOCK_COUNT and open_state is None:
                block_count(left, gap, n, trees, info, report, policy_sizes)
        if a1_refuted and not final:
            report["a1_check"] = "boundary-between-erasures"
            candidates = []
        if (PRUNE if prune is None else prune) and candidates:
            # A phase whose gap region cannot be tiled by tokens of the open
            # block with the right bit and byte counts has no completion.
            pf = PhaseFilter(left, gap, right, n, chain)
            feasible = [(q, toks) for q, toks in candidates if pf.feasible(q, n - emitted(toks))]
            report["pruned_phases"] = len(candidates) - len(feasible)
            candidates = feasible
        if (EDGE if edge is None else edge) and candidates:
            # The tokens of right[t:q] are known once t is: meet over every t
            # with a structure (the true completion's t is one of them).
            if pf is None:
                pf = PhaseFilter(left, gap, right, n, chain)
            if pf.ok:
                variants = {}
                for q, toks in candidates:
                    s_q = n - emitted(toks)
                    variants[q] = [(s_q - emitted(d), d + toks) for _, d in pf.edge_options(q, s_q)]
                report["edge_structures"] = sum(len(v) for v in variants.values())
    elif state[0] == "stored":
        start, length, final = state[1], state[2], state[3]
        end = start + length
        if end >= len(left) + gap:
            # The stored block covers the whole erasure; its remaining bytes
            # in `right` are literal output and its end position is known.
            k = end - len(left) - gap
            report["route"] = "stored"
            report["assumption"] = None
            if final:
                tail = [] if k == len(right) else None
            else:
                tail = chain.blocks_from(k * 8) if k < len(right) else None
            if k <= len(right) and tail is not None:
                candidates.append(("stored", [("raw", 0, k)] + tail))
        else:
            report["route"] = "stored-ends-in-gap"
            report["assumption"] = "unsupported"
    else:
        report["route"] = {"header": "header-in-gap", "past-end": "ended-before-gap",
                           "invalid": "invalid-prefix"}[state[0]]
        report["assumption"] = "unsupported"
    acc, kept = evaluate(candidates, pre, right, n, crc, variants, symbolic)
    if acc is None and resync and report.get("route") not in ("final", "stored", "ended-before-gap",
                                                              "invalid-prefix"):
        # H1 is refuted (or not applicable): a block boundary lies in the erasure.
        # Assumption A2: the first block header wholly after the erasure is the
        # earliest bit of `right` from which the stream parses validly to its end.
        report["h1"] = "refuted" if report.get("route") == "open-block" else "not-applicable"
        x, toks = find_resync(chain, n - p, resync_min_bits, resync_require_dynamic)
        report["resync_min_bits"] = resync_min_bits
        report["resync_require_dynamic"] = resync_require_dynamic
        report["route"] = "resync"
        report["assumption"] = ("earliest-dynamic-resync" if resync_require_dynamic
                                else "earliest-valid-resync")
        if x is not None:
            report["resync_bit"] = x
            acc, kept = evaluate([("x%d" % x, toks)], pre, right, n, crc, None, symbolic)
    report["candidates"] = [{"phase": q, "start": s} for q, s in kept]
    if acc is None:
        report["status"] = "empty"
        acc = list(pre) + [-1] * (n - p)
    else:
        report["status"] = "ok"
    if cut_vals and report["status"] == "ok":
        # Each decoding of the cut token is a real token of the open block
        # (cut_token_values refuses when it could end a non-final block), so a
        # byte all of them agree on is the output at that position whatever
        # completion follows.
        gained = 0
        for i, v in enumerate(cut_vals[0]):
            at = cut_vals[1] + i
            if v < 0:
                continue
            if acc[at] < 0:
                acc[at] = v
                gained += 1
            elif acc[at] != v:
                raise AssertionError("cut-token value disagrees with the meet at %d" % at)
        report["cut_values_gained"] = gained
    report["values"] = acc
    return report



def block_limit(sizes):
    """Largest block (in symbols) the encoder's policy allows, judged from the
    sizes of blocks that ended by that policy; None if the sizes fit no known
    policy. zlib: 2^m - 1. GNU gzip: multiples of 4096, or 32767."""
    full = {(1 << m) - 1 for m in range(7, 16)}
    if not sizes:
        return None if A1_STRICT else A1_MAX_SYMBOLS
    if all(x in full for x in sizes):
        return min(A1_MAX_SYMBOLS, max(sizes))
    if all(x % 4096 == 0 or x == 32767 for x in sizes):
        return 32767
    return None


def policy_size(sizes):
    """S if every policy-ended block seen has one zlib size 2^m - 1, else None."""
    full = {(1 << m) - 1 for m in range(7, 16)}
    if sizes and sizes[0] in full and all(x == sizes[0] for x in sizes):
        return sizes[0]
    return None


def block_count(left, gap, n, trees, info, report, policy_sizes=None):
    """zlib block policy (see BLOCK_COUNT): if the block open at the erasure
    could not reach the policy's S symbols inside it, it cannot end there, and
    A1 follows from the policy; the certificate then names the policy.

    With no policy-ended block visible (BLOCK_ANY_ZLIB), every S in
    `policy_sizes` (default: all zlib memLevels) is tried; an S the block has
    already exceeded is excluded (zlib would have ended the block there)."""
    sizes = info.get("sizes")
    S = policy_size(sizes)
    in_left = info.get("in_left")
    if in_left is None:
        return
    if S is not None:
        if in_left >= S:
            return      # the visible policy does not explain this block
        cands, name = [S], "zlib-block-policy-%d" % S
    elif BLOCK_ANY_ZLIB and not sizes:
        cands = sorted(set(policy_sizes)) if policy_sizes else list(ZLIB_SIZES)
        name = "zlib-block-policy-given" if policy_sizes else "zlib-block-policy-any"
    else:
        return
    # A block that already holds S symbols may still end in the erasure (its
    # end-of-block code is there); only S < in_left is excluded. An earlier
    # version also excluded S == in_left and named the policy on 11 of 10,899
    # erasures with a real boundary (t16/aborted/anyzlib-sound-first-bug.jsonl).
    cands = [x for x in cands if x >= in_left]
    try:
        from .exhaustive import head_state
        _, boundary, _, _ = head_state(left, n)
    except Exception:
        return
    lc = codes_of(trees[0])
    widths = [w for s_, (_, w) in lc.items() if s_ != 256]
    if 256 not in lc or not widths:
        return
    if S is not None:
        report["block_policy"] = S
        report["block_policy_blocks"] = len(sizes)
    avail = 8 * len(left) - boundary + 8 * gap      # bits from the cut token to the end of the erasure
    fit = [x for x in cands if (x - in_left) * min(widths) + lc[256][1] <= avail]
    if S is None:
        report["block_policy_sizes_fit"] = fit
    if not fit:
        report["assumption"] = name


def a1_block_check(left, gap, chain, candidates, need=lambda toks: 0, in_left=None, sizes=None, info=None):
    """Under A1 the open block holds its symbols in `left`, at least one token
    per longest-token bits of the erasure (and per largest emission of the
    bytes `need(toks)` the phase leaves to the erasure), and the symbols up to
    its end-of-block in `right` (fewest over the phases). Returns (limit, bound);
    limit is None when the stream does not look zlib-made.

    Unless the caller flushes, zlib ends every non-final Huffman block when its
    symbol buffer is full, at lit_bufsize - 1 = 2^(memLevel+6) - 1 symbols. The
    complete blocks seen in `left`, and after the open block in `right` (on any
    kept phase's parse), show whether the stream follows that policy and which
    buffer size it used. If some block has another length the encoder is not of
    this kind and the check is not applied."""
    if in_left is None:
        in_left, sizes = open_block_symbols(left, A1_FLUSH_AWARE)
        in_left = in_left or 0
    sizes = list(sizes or [])
    for item in chain.tail_memo.values():
        if item and item[1] != -1 and item[0] and item[0][0][0] == "tok":
            nxt = chain.tail_memo.get(item[1])
            if A1_FLUSH_AWARE and nxt and (not nxt[0] or (len(nxt[0]) == 1 and nxt[0][0][0] == "raw"
                                                          and nxt[0][0][2] == 0)):
                continue    # ended by an explicit flush, not by the block policy
            sizes.append(len(item[0]))
    # zlib: every policy-ended block has 2^m - 1 symbols (m = memLevel + 6).
    # GNU gzip (trees.c): a block ends when its symbol count is a multiple of
    # 4096 and the compression looks poor, or at LIT_BUFSIZE - 1 = 32767; it
    # never exceeds 32767 (checked on 245 blocks of gzip -1/-4/-6/-9 output).
    limit = block_limit(sizes)
    if info is not None:
        info.update(in_left=in_left, sizes=sizes)
    max_bits, max_emit = token_limits(chain.trees["open"])
    by_bits = -(-gap * 8 // (max_bits or MAX_TOKEN_BITS))
    bound = in_left + min(
        max(by_bits, -(-max(0, need(toks)) // max_emit) if max_emit else 0)
        + len(chain.run_block("open", q)[0] or [])
        for q, toks in candidates)
    return limit, bound

def evaluate(candidates, pre, right, n, crc, variants=None, symbolic=None):
    """Meet of the candidates' values. `variants[q]`, if given, lists ways to
    write phase q's suffix with the tokens just before it made explicit
    (output start, tokens); the phase's values are the meet over them."""
    p, acc, kept = len(pre), None, []
    for q, toks in candidates:
        s = n - emitted(toks)
        options = (variants or {}).get(q) or [(s, toks)]
        phase = None
        for s_, toks_ in options:
            if s_ < p:
                continue
            try:
                values = expand(pre, s_, toks_, right, n)
            except Invalid:
                continue
            vals = crc_constrain(values, p, s_, crc)
            if vals is None:
                continue
            if symbolic is not None:
                symbolic.append((q, s_, values))
            phase = meet(phase, vals, p)
        if phase is None:
            continue
        kept.append((q, s))
        acc = meet(acc, phase, p)
    return acc, kept


def find_resync(chain, max_emit, min_tail_bits=0, require_dynamic=RESYNC_REQUIRE_DYNAMIC):
    """Earliest bit x of `right` at which whole blocks parse to the end.

    With `require_dynamic`, only positions whose first block is a dynamic
    Huffman block (BTYPE=10) count. Fixed-Huffman blocks decode almost any
    bit string, so a fixed block that happens to end at the last byte is
    common by chance (S7: 121 spurious positions in 777 streams with no
    header after the erasure, all fixed). Positions leaving fewer than
    `min_tail_bits` bits of `right` are not searched.
    """
    r = chain.reader
    for x in range(max(0, len(chain.right) * 8 - max(3, min_tail_bits) + 1)):
        if require_dynamic:
            r.pos = x
            r.take(1)
            if r.take(2) != 2:
                continue
        toks = chain.blocks_from(x)
        if toks is not None and emitted(toks) <= max_emit:
            return x, toks
    return None, None
