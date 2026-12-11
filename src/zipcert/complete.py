"""Verified completion: fill the bytes a certificate leaves open, then check.

The certificate leaves gray only bytes that depend on the erased output: for
each completion shape kept (a phase of the suffix), every output byte is
either known or a copy of one erased output byte ("root"). Choosing the erased
output X = out[p:s] therefore fixes the whole member. A candidate X, however
it was produced (statistics, a language model, a reference copy), is accepted
only if the member it implies passes independent checks:

  length    the recorded expanded length;
  crc       the recorded CRC-32 (or Adler-32 for zlib);
  recompress  the encoder, identified on the intact parts, re-creates the
              compressed bytes outside the erasure bit for bit.

A wrong candidate passes the CRC with probability about 2^-32 per try, and the
recompression check independently requires every match and literal decision
after the erasure, which depend on X, to come out as recorded. Bytes of an
accepted completion are reported as "verified", a tier distinct from the
certified ones: they rest on the checks, not on a proof over all completions.
"""
import re
import zlib

from .certify import certify

ZLIB_PARAMS = [(lv, mem, st) for st in (0, 1, 2, 3) for mem in (8, 9)
               for lv in (6, 9, 1, 5, 4, 3, 2, 7, 8)]


def skeletons(left, gap, right, n, crc=None, **kw):
    """Certificate plus the symbolic shapes it keeps: (report, [(phase, p, s, values)]).
    values[i] < 256 is a known byte; 256 + j is erased output byte j (p <= j < s)."""
    shapes = []
    rep = certify(left, gap, right, n, crc, symbolic=shapes, **kw)
    out = []
    for q, s, values in shapes:
        roots = [v for v in values if v >= 256]
        p0 = min(roots) - 256 if roots else s
        out.append((q, p0, s, values))
    return rep, out


def fill(values, p, middle):
    """The member implied by erased output `middle` (= out[p:p+len(middle)])."""
    return bytes(v if v < 256 else middle[v - 256 - p] for v in values)


def recompress(data, params):
    lv, mem, st = params
    c = zlib.compressobj(lv, zlib.DEFLATED, -15, mem, st)
    return c.compress(data) + c.flush()


def identify_encoder(left, gap, right, candidate):
    """zlib parameters under which `candidate` re-creates the compressed bytes
    outside the erasure, or None."""
    for params in ZLIB_PARAMS:
        if matches(recompress(candidate, params), left, gap, right):
            return params
    return None


def matches(comp, left, gap, right):
    g = len(left)
    return (len(comp) == g + gap + len(right) and comp[:g] == left
            and comp[g + gap:] == right)


def verify(candidate, left, gap, right, n, crc=None, params=None, adler=None):
    """Checks a whole candidate member. Returns dict(length, crc, recompress, params)."""
    res = {"length": len(candidate) == n}
    if crc is not None:
        res["crc"] = zlib.crc32(candidate) == crc
    if adler is not None:
        res["adler"] = zlib.adler32(candidate) == adler
    if params is not None:
        res["recompress"] = matches(recompress(candidate, params), left, gap, right)
        res["params"] = params
    else:
        found = identify_encoder(left, gap, right, candidate)
        res["recompress"] = found is not None
        res["params"] = found
    res["ok"] = all(v for k, v in res.items() if k != "params")
    return res


def try_candidates(left, gap, right, n, crc, shapes, propose, params=None, limit=16):
    """For each kept shape ask `propose(prefix, length, shape)` for candidate
    middles (bytes of length s - p) and verify the implied members. Returns
    (accepted, tried): accepted is a list of (shape index, candidate member)."""
    accepted, tried = [], 0
    for k, (q, p, s, values) in enumerate(shapes):
        prefix = bytes(values[:p])
        for middle in propose(prefix, s - p, (q, p, s, values))[:limit]:
            if len(middle) != s - p:
                continue
            tried += 1
            member = fill(values, p, middle)
            if verify(member, left, gap, right, n, crc, params)["ok"]:
                accepted.append((k, member))
    return accepted, tried


def verified_values(accepted, n):
    """Meet of accepted members: bytes on which every accepted completion agrees.
    With one accepted completion this is the whole member."""
    if not accepted:
        return [-1] * n
    acc = list(accepted[0][1])
    for _, m in accepted[1:]:
        for i in range(n):
            if acc[i] != m[i]:
                acc[i] = -1
    return acc


def crc_repair(values, p, middle, suspects, crc):
    """Re-solve up to four erased output bytes with the CRC-32.

    `suspects` are indices into `middle` (positions p + i of the erased output)
    that the generator is least sure of. CRC-32 is affine over GF(2), and an
    erased byte also changes every later copy of it, so each of its 8 bits has
    a fixed effect on the CRC of the member. Solving the 32 equations gives the
    suspects' values that make the CRC right, if the other bytes are right.
    Returns the repaired middle, or None if the system has no unique solution.
    The result has used the CRC up: it must then pass the recompression check."""
    if not suspects or len(suspects) > 4:
        return None
    base = fill(values, p, middle)
    n = len(base)
    zero = zlib.crc32(bytes(n))
    want = zlib.crc32(base) ^ crc
    cols = []
    for j in suspects:
        where = [i for i, v in enumerate(values) if v == 256 + p + j]
        for bit in range(8):
            e = bytearray(n)
            for i in where:
                e[i] = 1 << bit
            cols.append(zlib.crc32(bytes(e)) ^ zero)
    # Gaussian elimination: find x with XOR of cols[k] for x_k = 1 equal to want.
    m = len(cols)
    rows = [(cols[k], 1 << k) for k in range(m)]
    basis = {}
    for vec, comb in rows:
        for b in range(31, -1, -1):
            if not vec >> b & 1:
                continue
            if b in basis:
                vec ^= basis[b][0]
                comb ^= basis[b][1]
            else:
                basis[b] = (vec, comb)
                break
        else:
            if vec == 0:
                return None                      # dependent columns: not unique
    x, t = 0, want
    for b in range(31, -1, -1):
        if t >> b & 1:
            if b not in basis:
                return None
            t ^= basis[b][0]
            x ^= basis[b][1]
    out = bytearray(middle)
    for idx, j in enumerate(suspects):
        out[j] ^= (x >> (8 * idx)) & 0xFF
    return bytes(out)


K = 24


def align_proposals(ref, prefix, values, p, s):
    """Candidate X (length s - p) from reference text `ref`."""
    L = s - p
    out = set()
    tail = prefix[-K:]
    after = []                                   # first run of known bytes after s
    for v in values[s:]:
        if v >= 256:
            if len(after) >= 8:
                break
            after = []
            continue
        after.append(v)
        if len(after) >= K:
            break
    after = bytes(after)
    for m in re.finditer(re.escape(tail), ref):
        a = m.end()
        out.add(ref[a:a + L])
        if after:
            b = ref.find(after, a)
            if b >= 0 and b - a != L:
                out.add(ref[a:b][:L])
    if after:
        for m in re.finditer(re.escape(after), ref):
            if m.start() >= L:
                out.add(ref[m.start() - L:m.start()])
    return [x for x in out if len(x) == L]
