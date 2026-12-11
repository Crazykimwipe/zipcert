"""Bounded RFC 1951 syntax reader. Bit offsets are relative to a raw ZIP payload."""

from functools import lru_cache


class Invalid(Exception):
    """A complete syntax element is illegal."""


class Short(Exception):
    """The next element needs bits outside the supplied interval."""


class Bits:
    def __init__(self, data, pos=0):
        self.data = data
        self.pos = pos

    def peek(self, width):
        offset = self.pos // 8
        word = int.from_bytes(self.data[offset:offset + 3], "little")
        return (word >> (self.pos % 8)) & ((1 << width) - 1)

    def take(self, width):
        if self.pos + width > len(self.data) * 8:
            raise Short
        value = self.peek(width)
        self.pos += width
        return value


@lru_cache(maxsize=24)
def alphabet(lengths, singleton=True, empty=False):
    longest = max(lengths)
    if longest == 0:
        if empty:
            return (0, (None,))
        raise Invalid
    counts = [lengths.count(w) for w in range(longest + 1)]
    counts[0] = 0
    capacity = 1
    starts = [0] * (longest + 1)
    for w in range(1, longest + 1):
        capacity = capacity * 2 - counts[w]
        if capacity < 0:
            raise Invalid
        starts[w] = (starts[w - 1] + counts[w - 1]) * 2
    if capacity and not (singleton and longest == 1):
        raise Invalid
    table = [None] * (1 << longest)
    for sym, width in enumerate(lengths):
        if width:
            code = starts[width]
            starts[width] += 1
            reverse = int(format(code, "0%db" % width)[::-1], 2)
            item = (sym, width)
            for idx in range(reverse, len(table), 1 << width):
                table[idx] = item
    return longest, tuple(table)


FIXED = (alphabet((8,) * 144 + (9,) * 112 + (7,) * 24 + (8,) * 8),
         alphabet((5,) * 32))
ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
LBASE = (3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258)
DBASE = (1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577)


def symbol(reader, tree):
    width, table = tree
    item = table[reader.peek(width)]
    if item is None:
        if reader.pos + width > len(reader.data) * 8:
            raise Short
        raise Invalid
    sym, n = item
    if reader.pos + n > len(reader.data) * 8:
        raise Short
    reader.pos += n
    return sym


def tables(reader, kind):
    if kind == 1:
        return FIXED
    if kind != 2:
        raise Invalid
    nl, nd, nc = reader.take(5) + 257, reader.take(5) + 1, reader.take(4) + 4
    if nl > 286:
        raise Invalid
    lens = [0] * 19
    for i in ORDER[:nc]:
        lens[i] = reader.take(3)
    header = alphabet(tuple(lens), singleton=False)
    codes = []
    while len(codes) < nl + nd:
        k = symbol(reader, header)
        if k < 16:
            codes.append(k)
        elif k == 16:
            if not codes:
                raise Invalid
            codes.extend([codes[-1]] * (reader.take(2) + 3))
        elif k == 17:
            codes.extend([0] * (reader.take(3) + 3))
        else:
            codes.extend([0] * (reader.take(7) + 11))
    if len(codes) != nl + nd or not codes[256]:
        raise Invalid
    return alphabet(tuple(codes[:nl])), alphabet(tuple(codes[nl:]), empty=True)


def token(reader, trees):
    """Return (emission length, distance), using -(literal+1) for a literal."""
    lit, dist = trees
    k = symbol(reader, lit)
    if k < 256:
        return 1, -1 - k
    if k == 256:
        return 0, 0
    if k > 285:
        raise Invalid
    i = k - 257
    length = LBASE[i] + reader.take(0 if i == 28 else max(0, i // 4 - 1))
    j = symbol(reader, dist)
    if j >= 30:
        raise Invalid
    return length, DBASE[j] + reader.take(max(0, j // 2 - 1))


def emit(out, length, arg, limit):
    if len(out) + length > limit or arg > len(out):
        raise Invalid
    if arg < 0:
        out.append(-1 - arg)
    else:
        start = len(out) - arg
        if arg >= length:
            out.extend(out[start:start + length])
        else:
            seed = out[start:]
            out.extend((seed * ((length + arg - 1) // arg))[:length])


def stored_header(reader):
    reader.pos = (reader.pos + 7) // 8 * 8
    n, inv = reader.take(16), reader.take(16)
    if n ^ inv != 65535:
        raise Invalid
    return reader.pos // 8, n


def prefix(left, size):
    """Return complete emissions and the decoder state at first missing bit."""
    r, out = Bits(left), bytearray()
    state = ("header",)
    try:
        while True:
            state = ("header",)
            final, kind = r.take(1), r.take(2)
            if kind == 0:
                start, n = stored_header(r)
                if n > size - len(out):
                    raise Invalid
                available = min(n, len(left) - start)
                out.extend(left[start:start + available])
                if available < n:
                    return out, ("stored", start, n, final)
                r.pos = (start + n) * 8
            else:
                trees = tables(r, kind)
                state = ("huffman", final, kind, trees)
                while True:
                    length, arg = token(r, trees)
                    if not length:
                        break
                    emit(out, length, arg, size)
            if final:
                return out, ("past-end",)
    except Short:
        return out, state


def stored_expressions(left, gap, right, size, cold=False):
    """Parse one concrete control stream, with erased stored bytes as alias IDs."""
    raw = left + bytes(gap) + right
    r, out = Bits(raw), []
    while True:
        final, kind = r.take(1), r.take(2)
        if kind == 0:
            start, n = stored_header(r)
            if start + n > len(raw) or len(out) + n > size:
                raise Invalid
            for i in range(start, start + n):
                out.append(256 + i - len(left) if len(left) <= i < len(left) + gap else raw[i])
                if cold and i + 1 == len(left) + gap:
                    out[:] = [256] * len(out)
            r.pos = (start + n) * 8
        else:
            trees = tables(r, kind)
            while True:
                length, arg = token(r, trees)
                if not length:
                    break
                emit(out, length, arg, size)
        if final:
            if len(out) != size or (r.pos + 7) // 8 != len(raw):
                raise Invalid
            return out
