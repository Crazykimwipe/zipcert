"""Exhaustive certification of a small erasure (k bytes, all 256^k fills).

Every fill x is decoded only from the last complete token before the erasure
to the first token boundary at or after its end, at bit q (0 <= q < 48) of the
intact data that follows. From there the decoding no longer depends on x: it is
the same token sequence for every fill that reaches q, so it is decoded once
per q (the "tail"). A fill gives a valid member iff
  - its own tokens are legal (codes, distances within the output so far),
  - the tail from q decodes to the exact end of the data, and
  - the expanded length is n: H + m(x) + tail_len(q) == n,
and it matches the CRC-32 iff crc0[q] ^ XOR_j W_q[j][Y_j(x)] == crc, where Y(x)
is its output before q: every byte after q is a literal of the tail or a copy
of an earlier byte, so the CRC is affine in Y. A fill that ends the block inside
the erasure (end-of-block code) is not followed symbolically; it is checked
in full with zlib. The bytes on which all valid fills agree are certified by
exhaustion: no assumption beyond the erasure model (k bytes erased at a known
place, the rest, n and the CRC intact).

The scan is written against the array module `xp` (numpy, or cupy on a GPU)."""

import zlib

import numpy as np

from .syntax import DBASE, LBASE, Bits, Invalid, Short, emit, stored_header, tables, token


class Unsupported(Exception):
    pass


LEXT = [0 if i == 28 else max(0, i // 4 - 1) for i in range(29)]
DEXT = [max(0, j // 2 - 1) for j in range(30)]
R_NEED = 14                                   # bytes of the right side a fill may read


def _crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        t.append(c)
    return np.array(t, dtype=np.uint32)


TAB = _crc_table()


def head_state(left, n):
    """Decode the intact left part; return (output, boundary bit, final, trees)."""
    r, out = Bits(left), bytearray()
    try:
        while True:
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, ln = stored_header(r)
                if start + ln > len(left):
                    raise Unsupported("erasure inside a stored block")
                out.extend(left[start:start + ln])
                r.pos = (start + ln) * 8
                if final:
                    raise Unsupported("stream ends before the erasure")
                continue
            trees = tables(r, kind)
            while True:
                at = r.pos
                try:
                    length, arg = token(r, trees)
                except Short:
                    return bytes(out), at, final, trees
                if not length:
                    break
                emit(out, length, arg, n)
            if final:
                raise Unsupported("stream ends before the erasure")
    except Short:
        raise Unsupported("erasure inside a block header")


def tail(right, q, final, trees, n):
    """Tokens from bit q of `right` to the end; None if not a valid ending."""
    r, toks = Bits(right, q), []
    try:
        while True:
            while True:
                length, arg = token(r, trees)
                if not length:
                    break
                toks.append((length, arg))
            if final:
                break
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, ln = stored_header(r)
                if start + ln > len(right):
                    return None
                toks.extend((1, -1 - b) for b in right[start:start + ln])
                r.pos = (start + ln) * 8
            else:
                trees = tables(r, kind)
    except (Invalid, Short):
        return None
    if (r.pos + 7) // 8 != len(right):
        return None
    if sum(t[0] for t in toks) > n:
        return None
    return toks


def tail_model(head, toks, n):
    """For a tail: m (bytes the fill must give), crc0 and W (m x 256), or None."""
    H = len(head)
    Lt = sum(t[0] for t in toks)
    m = n - H - Lt
    if m < 1:
        return None
    zconst = np.full(Lt, -1, dtype=np.int16)
    zy = np.full(Lt, -1, dtype=np.int32)
    t = 0
    for length, arg in toks:
        if arg < 0:
            zconst[t] = -1 - arg
            t += 1
            continue
        if arg > H + m + t:
            return None
        for _ in range(length):
            src = H + m + t - arg
            if src < H:
                zconst[t] = head[src]
            elif src < H + m:
                zy[t] = src - H
            else:
                zconst[t], zy[t] = zconst[src - H - m], zy[src - H - m]
            t += 1
    return dict(m=m, zconst=zconst, zy=zy)


def crc_model(head, model, n, C):
    """crc0 and W (m x 256 uint32) so that crc = crc0 ^ XOR_j W[j][Y_j]."""
    H, m, zconst, zy = len(head), model["m"], model["zconst"], model["zy"]
    base = head + bytes(m) + bytes(np.where(zconst < 0, 0, zconst).astype(np.uint8))
    W = C[:m].copy()                         # C is indexed from position H
    sel = np.nonzero(zy >= 0)[0]
    np.bitwise_xor.at(W, zy[sel], C[m + sel])
    return zlib.crc32(base), W


def crc_contrib(H, n):
    """C[i][v]: change of the CRC-32 of an n-byte message when byte H+i is XORed with v."""
    C = np.empty((n - H, 256), dtype=np.uint32)
    cur = TAB.copy()
    for i in range(n - H - 1, -1, -1):
        C[i] = cur
        cur = TAB[cur & 0xFF] ^ (cur >> np.uint32(8))
    return C


class Engine:
    def __init__(self, left, k, right, n, crc=None, xp=np, q_max=48):
        if k > 5:
            raise Unsupported("k > 5")
        self.xp, self.k, self.n, self.crc = xp, k, n, crc
        self.left, self.right = left, right
        head, boundary, final, trees = head_state(left, n)
        self.head, self.H = head, len(head)
        b0 = boundary // 8
        self.final, self.b0 = final, b0
        local = left[b0:]
        self.p0 = boundary - 8 * b0
        self.gap_start = 8 * len(local)
        self.gap_end = self.gap_start + 8 * k
        buf = local + bytes(k) + right[:R_NEED]
        if len(buf) > 32:
            raise Unsupported("local window too long")
        buf = buf.ljust(40, b"\0")
        self.F = [int.from_bytes(buf[8 * i:8 * i + 8], "little") for i in range(5)]
        lit, dist = trees
        self.LS, self.LL = self._table(lit)
        self.DS, self.DL = self._table(dist)
        self.models, self.tails = {}, 0
        C = crc_contrib(self.H, n) if crc is not None else None
        for q in range(q_max):
            toks = tail(right, q, final, trees, n)
            if toks is None:
                continue
            self.tails += 1
            md = tail_model(head, toks, n)
            if md is None:
                continue
            if C is not None:
                md["crc0"], md["W"] = crc_model(head, md, n, C)
            self.models[q] = md
        self.m_need = np.full(q_max, -1, dtype=np.int64)
        for q, md in self.models.items():
            self.m_need[q] = md["m"]
        self.Hb = np.frombuffer(head[-32768:].rjust(32768, b"\0"), dtype=np.uint8)

    @staticmethod
    def _table(tree):
        width, table = tree
        sym = np.full(1 << 15, -1, dtype=np.int32)
        ln = np.zeros(1 << 15, dtype=np.int64)
        if width:
            idx = np.arange(1 << 15) & ((1 << width) - 1)
            s = np.array([e[0] if e else -1 for e in table], dtype=np.int32)
            w = np.array([e[1] if e else 0 for e in table], dtype=np.int64)
            sym, ln = s[idx], w[idx]
        return sym, ln

    # ---- vectorised scan -------------------------------------------------
    def _words(self, xs):
        xp, u = self.xp, self.xp.uint64
        W = xp.empty((xs.shape[0], 6), dtype=u)
        for i in range(5):
            W[:, i] = u(self.F[i])
        W[:, 5] = u(0)
        s = self.gap_start
        w, sh = s // 64, s % 64
        W[:, w] |= xs << u(sh)
        if sh and sh + 8 * self.k > 64:
            W[:, w + 1] |= xs >> u(64 - sh)
        return W

    def _peek(self, W, pos, nbits):
        xp, u = self.xp, self.xp.uint64
        w = (pos >> 6).astype(xp.int64)
        s = (pos & 63).astype(u)
        rows = xp.arange(W.shape[0])
        lo = W[rows, w] >> s
        hi = W[rows, w + 1] << ((u(64) - s) & u(63))
        hi = xp.where(s == u(0), u(0), hi)
        mask = (u(1) << xp.asarray(nbits).astype(u)) - u(1)
        return ((lo | hi) & mask).astype(xp.int64)

    def _scan(self, xs, keep_y=False, m_cap=0):
        """Decode fills xs up to the erasure end. Returns (status, q, m, Y).
        status: 0 dead, 1 reached q, 2 end-of-block inside (checked apart)."""
        xp = self.xp
        N = xs.shape[0]
        W = self._words(xs)
        LS, LL, DS, DL = (xp.asarray(a) for a in (self.LS, self.LL, self.DS, self.DL))
        LB, LE = xp.asarray(np.array(LBASE)), xp.asarray(np.array(LEXT))
        DB, DE = xp.asarray(np.array(DBASE)), xp.asarray(np.array(DEXT))
        pos = xp.full(N, self.p0, dtype=xp.int64)
        m = xp.zeros(N, dtype=xp.int64)
        status = xp.zeros(N, dtype=xp.int8)
        active = xp.ones(N, dtype=bool)
        Y = xp.zeros((N, m_cap), dtype=xp.uint8) if keep_y else None
        Hb = xp.asarray(self.Hb)
        while True:
            idx = xp.nonzero(active)[0]
            if idx.shape[0] == 0:
                break
            Wi, p, mi = W[idx], pos[idx], m[idx]
            v = self._peek(Wi, p, 15)
            sym, ln = LS[v], LL[v]
            p2 = p + ln
            dead = (sym < 0) | (sym >= 286)
            lit, eob = sym < 256, sym == 256
            mt = (sym > 256) & ~dead
            i = xp.clip(sym - 257, 0, 28)
            le = LE[i]
            length = LB[i] + self._peek(Wi, p2, le)
            p3 = p2 + le
            dv = self._peek(Wi, p3, 15)
            ds, dl = DS[dv], DL[dv]
            bad_d = (ds < 0) | (ds >= 30)
            dc = xp.clip(ds, 0, 29)
            de = DE[dc]
            dist = DB[dc] + self._peek(Wi, p3 + dl, de)
            p4 = p3 + dl + de
            dead |= mt & (bad_d | (dist > self.H + mi))
            newm = mi + xp.where(lit & ~dead, 1, xp.where(mt & ~dead, length, 0))
            newp = xp.where(mt, p4, p2)
            if keep_y:
                ok = ~dead & (newm <= m_cap)
                dead |= ~dead & (newm > m_cap)
                L_ = idx[lit & ok]
                Y[L_, m[L_]] = sym[lit & ok].astype(xp.uint8)
                sel = mt & ok
                if bool(sel.any()):
                    S, st, dd, ll = idx[sel], mi[sel], dist[sel], length[sel]
                    for t in range(int(ll.max())):
                        g = t < ll
                        if not bool(g.any()):
                            break
                        S_, dst = S[g], st[g] + t
                        src = dst - dd[g]
                        fromY = src >= 0
                        val = xp.where(fromY, Y[S_, xp.maximum(src, 0)], Hb[xp.clip(32768 + src, 0, 32767)])
                        Y[S_, dst] = val
            status[idx[dead]] = 0
            fin = ~dead & eob
            status[idx[fin]] = 2
            reach = ~dead & ~eob & (newp >= self.gap_end)
            status[idx[reach]] = 1
            pos[idx] = newp
            m[idx] = newm
            active[idx[dead | fin | reach]] = False
        q = pos - self.gap_end
        return status, q, m, Y

    def run(self, batch=1 << 20, progress=None, fallback_limit=200000):
        """Scan all fills. Returns a dict with counts, and the per-position
        common values over the valid fills (length only, and with CRC)."""
        xp = self.xp
        total = 256 ** self.k
        mneed = xp.asarray(self.m_need)
        m_cap = int(max([md["m"] for md in self.models.values()], default=0))
        acc = {"length": {}, "crc": {}}
        counts = dict(fills=total, reach=0, eob=0, valid_length=0, valid_crc=0)
        fallback = []
        for lo in range(0, total, batch):
            xs = xp.arange(lo, min(lo + batch, total), dtype=xp.uint64)
            st, q, m, _ = self._scan(xs)
            counts["reach"] += int((st == 1).sum())
            e = xp.nonzero(st == 2)[0]
            counts["eob"] += int(e.shape[0])
            if len(fallback) <= fallback_limit:
                fallback.extend(int(v) for v in (xs[e].get() if hasattr(xs, "get") else xs[e]))
            qc = xp.clip(q, 0, len(self.m_need) - 1)
            good = (st == 1) & (q >= 0) & (q < len(self.m_need)) & (mneed[qc] == m)
            gi = xp.nonzero(good)[0]
            counts["valid_length"] += int(gi.shape[0])
            if gi.shape[0] == 0:
                continue
            xs2 = xs[gi]
            st2, q2, m2, Y = self._scan(xs2, keep_y=True, m_cap=m_cap)
            for qq in [int(v) for v in xp.unique(q2)]:
                md = self.models[qq]
                rows = xp.nonzero(q2 == qq)[0]
                Yq = Y[rows, :md["m"]]
                self._acc(acc["length"], qq, Yq)
                if self.crc is not None:
                    Wq = xp.asarray(md["W"])
                    c = xp.full(rows.shape[0], md["crc0"], dtype=xp.uint32)
                    for j in range(md["m"]):
                        c ^= Wq[j][Yq[:, j].astype(xp.int64)]
                    hit = xp.nonzero(c == xp.uint32(self.crc))[0]
                    counts["valid_crc"] += int(hit.shape[0])
                    if hit.shape[0]:
                        self._acc(acc["crc"], qq, Yq[hit])
            if progress:
                progress(lo, total, counts)
        counts["fallback_complete"] = counts["eob"] <= fallback_limit
        res = dict(counts=counts, H=self.H, models=len(self.models), tails=self.tails)
        fb_outputs = []
        if counts["fallback_complete"]:
            for x in fallback:
                try:
                    d = zlib.decompressobj(-15)
                    o = d.decompress(self.left + x.to_bytes(self.k, "little") + self.right, self.n + 1)
                except zlib.error:
                    continue
                if d.eof and not d.unused_data and len(o) == self.n:
                    fb_outputs.append(o)
        res["fallback_valid_length"] = len(fb_outputs)
        res["fallback_valid_crc"] = sum(1 for o in fb_outputs if zlib.crc32(o) == self.crc)
        for label in ("length", "crc"):
            outs = [o for o in fb_outputs if label == "length" or zlib.crc32(o) == self.crc]
            res[label] = self._common(acc[label], outs) if counts["fallback_complete"] else None
        return res

    def _acc(self, store, q, Yq):
        xp = self.xp
        if Yq.shape[0] == 0:
            return
        ref = Yq[0] if q not in store else store[q][0]
        same = xp.all(Yq == ref[None, :], axis=0)
        if q in store:
            same &= store[q][1]
        store[q] = (ref, same)

    def _common(self, store, outs):
        """values[i] (i in [H, n)): the common byte, -1 where fills differ,
        -2 where there is no valid fill at all."""
        n, H = self.n, self.H
        common = None

        def meet(vals):
            nonlocal common
            if common is None:
                common = vals
            else:
                common = np.where(common == vals, common, -1)

        for q, (ref, same) in store.items():
            ref = ref.get() if hasattr(ref, "get") else ref
            same = same.get() if hasattr(same, "get") else same
            md = self.models[q]
            mq = md["m"]
            yv = np.where(same, ref.astype(np.int32), -1)
            z = np.where(md["zconst"] >= 0, md["zconst"].astype(np.int32), yv[np.maximum(md["zy"], 0)])
            meet(np.concatenate([yv, z]))
        for o in outs:
            meet(np.frombuffer(o[H:], dtype=np.uint8).astype(np.int32))
        if common is None:
            return None
        return common


def certify_exhaustive(left, k, right, n, crc=None, xp=np, batch=1 << 20):
    """Certificate by exhaustion. values[i] >= 0: byte i is the same in every
    valid completion (CRC used when given); -1 otherwise."""
    eng = Engine(left, k, right, n, crc, xp=xp)
    res = eng.run(batch=batch)
    label = "crc" if crc is not None else "length"
    common = res[label]
    values = list(eng.head)
    if common is None:
        values += [-1] * (n - eng.H)
        status = "incomplete" if not res["counts"]["fallback_complete"] else "no valid completion"
    else:
        values += [int(v) for v in common]
        status = "ok"
    return dict(values=values, prefix=eng.H, route="exhaustive", assumption=None, status=status,
                counts=res["counts"], fallback_valid_length=res["fallback_valid_length"],
                fallback_valid_crc=res["fallback_valid_crc"], tails=res["tails"], models=res["models"],
                common_length=res["length"])
