"""Exact projection of a fixed-length alias-valued byte sequence through ZIP CRC-32."""

import zlib


def _advance_byte(value):
    for _ in range(8):
        value = (value >> 1) ^ (0xEDB88320 if value & 1 else 0)
    return value


SHIFT = tuple(_advance_byte(i) for i in range(256))
LAST = tuple(zlib.crc32(bytes([1 << b])) ^ zlib.crc32(b"\0") for b in range(8))


def _reduce(value, basis):
    mix = 0
    while value:
        pivot = value.bit_length() - 1
        if pivot not in basis:
            break
        vec, repr_bits = basis[pivot]
        value ^= vec
        mix ^= repr_bits
    return value, mix


def _indices(bits):
    while bits:
        one = bits & -bits
        yield one.bit_length() - 1
        bits ^= one


def project(expr, roots, crc, witnesses=False):
    """Return fixed bytes (-1 for undetermined), metadata, and optional actual fills.

    IDs 256+r select a root. Stored roots are actual erased bytes. A Huffman
    caller uses the same projection on a relaxation of the missing grammar.
    """
    columns = [0] * (8 * roots)
    effects = list(LAST)
    baseline = bytearray(len(expr))
    for i in range(len(expr) - 1, -1, -1):
        v = expr[i]
        if v < 256:
            baseline[i] = v
        else:
            j = 8 * (v - 256)
            for b, effect in enumerate(effects):
                columns[j + b] ^= effect
        effects = [(e >> 8) ^ SHIFT[e & 255] for e in effects]
    basis, pivots, variable_pivots = {}, [], 0
    fixed_bits = bytearray(roots)
    first_null = None
    for j, col in enumerate(columns):
        rem, mix = _reduce(col, basis)
        if rem:
            k = len(pivots)
            basis[rem.bit_length() - 1] = rem, mix ^ (1 << k)
            pivots.append(j)
        else:
            variable_pivots |= mix
            if first_null is None:
                first_null = (j, mix)
    rem, mix = _reduce(crc ^ zlib.crc32(baseline), basis)
    meta = {"rank": len(pivots), "free_bits": 8 * roots - len(pivots)}
    if rem:
        return None, meta, []
    fill = bytearray(roots)
    for k in _indices(mix):
        j = pivots[k]
        fill[j // 8] ^= 1 << (j % 8)
    for k, j in enumerate(pivots):
        if not (variable_pivots >> k) & 1:
            fixed_bits[j // 8] |= 1 << (j % 8)
    fixed_roots = [v if mask == 255 else -1 for v, mask in zip(fill, fixed_bits)]
    out = [v if v < 256 else fixed_roots[v - 256] for v in expr]
    fills = []
    if witnesses:
        fills.append(fill.hex())
        if first_null is not None:
            dep, mix = first_null
            other = bytearray(fill)
            for j in [dep] + [pivots[k] for k in _indices(mix)]:
                other[j // 8] ^= 1 << (j % 8)
            fills.append(other.hex())
    return out, meta, fills
