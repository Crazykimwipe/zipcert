"""Full RFC 1951 inflater that records block structure and token positions."""

from .syntax import Bits, FIXED, Invalid, emit, stored_header, tables, token


class Block:
    __slots__ = ("start_bit", "data_bit", "end_bit", "final", "kind", "out_start", "out_end", "symbols")

    def __init__(self, start_bit, final, kind, out_start):
        self.start_bit = start_bit
        self.data_bit = None
        self.end_bit = None
        self.final = final
        self.kind = kind
        self.out_start = out_start
        self.out_end = None
        self.symbols = 0

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


def inflate_trace(data, limit=1 << 31, tokens=False):
    """Return (output bytes, blocks, token list).

    Each token is (start_bit, end_bit, out_pos, length, arg) for Huffman blocks;
    stored bytes are reported as one token per block with arg=None.
    """
    r, out, blocks, toks = Bits(data), bytearray(), [], []
    while True:
        start = r.pos
        final, kind = r.take(1), r.take(2)
        b = Block(start, final, kind, len(out))
        if kind == 0:
            first, n = stored_header(r)
            if first + n > len(data) or len(out) + n > limit:
                raise Invalid
            b.data_bit = first * 8
            if tokens:
                toks.append((first * 8, (first + n) * 8, len(out), n, None))
            out.extend(data[first:first + n])
            r.pos = (first + n) * 8
            b.symbols = n
        else:
            trees = tables(r, kind)
            b.data_bit = r.pos
            while True:
                at = r.pos
                length, arg = token(r, trees)
                if not length:
                    break
                if tokens:
                    toks.append((at, r.pos, len(out), length, arg))
                emit(out, length, arg, limit)
                b.symbols += 1
        b.end_bit = r.pos
        b.out_end = len(out)
        blocks.append(b)
        if final:
            return bytes(out), blocks, toks
