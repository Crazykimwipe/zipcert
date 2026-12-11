"""PNG: find the zlib stream in the IDAT chunks, size it from IHDR, and carry a
byte-level certificate through the scanline filters to a pixel-level one.

Only the standard library is used (zlib, struct) so the module can later run
under Pyodide/WASM.
"""

import struct
import zlib

SIG = b"\x89PNG\r\n\x1a\n"
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


class Unsupported(Exception):
    pass


def chunks(data):
    pos = 8
    while pos + 12 <= len(data):
        length, = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4:pos + 8]
        yield pos, length, ctype
        pos += 12 + length
        if ctype == b"IEND":
            break


def row_bytes(width, bit_depth, channels):
    return (width * bit_depth * channels + 7) // 8


def expanded_size(width, height, bit_depth, color_type, interlace):
    ch = CHANNELS[color_type]
    if not interlace:
        return height * (1 + row_bytes(width, bit_depth, ch))
    n = 0
    for xs, ys, dx, dy in ADAM7:
        pw = (width - xs + dx - 1) // dx if width > xs else 0
        ph = (height - ys + dy - 1) // dy if height > ys else 0
        if pw and ph:
            n += ph * (1 + row_bytes(pw, bit_depth, ch))
    return n


def layout(data, bad=()):
    """Parse the chunk structure. `bad` file ranges may not touch chunk framing."""
    if data[:8] != SIG:
        raise Unsupported("not a PNG")
    info = {"idat": [], "plte": None}
    for off, length, ctype in chunks(data):
        frame = [(off, off + 8), (off + 8 + length, off + 12 + length)]
        for a, b in bad:
            for fa, fb in frame:
                if a < fb and b > fa:
                    raise Unsupported("damage touches the chunk framing at offset %d" % off)
        if ctype == b"IHDR":
            w, h, bd, ct, _, _, il = struct.unpack_from(">IIBBBBB", data, off + 8)
            info.update(width=w, height=h, bit_depth=bd, color_type=ct, interlace=il)
        elif ctype == b"PLTE":
            info["plte"] = data[off + 8:off + 8 + length]
        elif ctype == b"IDAT":
            info["idat"].append((off + 8, length))
    if "width" not in info or not info["idat"]:
        raise Unsupported("missing IHDR or IDAT")
    info["n"] = expanded_size(info["width"], info["height"], info["bit_depth"],
                              info["color_type"], info["interlace"])
    return info


def zstream(data, segs):
    return b"".join(data[o:o + n] for o, n in segs)


def to_stream(ranges, segs):
    """Map file byte ranges to zlib-stream ranges (IDAT data only)."""
    out, z = [], 0
    for o, n in segs:
        for a, b in ranges:
            lo, hi = max(a, o), min(b, o + n)
            if lo < hi:
                out.append((z + lo - o, z + hi - o))
        z += n
    return out


def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def unfilter(values, tiers, width, height, bit_depth, color_type):
    """Undo the scanline filters of a non-interlaced image.

    values[i] is the filtered byte or -1; tiers[i] is 2/1/0 (certified /
    certified under an assumption / unknown). A reconstructed byte gets the
    lowest tier of everything it was computed from; any unknown input makes
    it unknown. Returns (raw values, raw tiers), rows without filter bytes.
    """
    ch = CHANNELS[color_type]
    stride = row_bytes(width, bit_depth, ch)
    bpp = max(1, bit_depth * ch // 8)
    raw = [0] * (height * stride)
    rt = bytearray(height * stride)
    prior = [0] * stride
    ptier = bytearray([2]) * stride
    for y in range(height):
        base = y * (stride + 1)
        f, ft = values[base], tiers[base]
        row = [0] * stride
        tier = bytearray(stride)
        for x in range(stride):
            v, t = values[base + 1 + x], min(tiers[base + 1 + x], ft)
            if f < 0 or f > 4 or v < 0 or t == 0:
                row[x], tier[x] = -1, 0
                continue
            a, ta = (row[x - bpp], tier[x - bpp]) if x >= bpp else (0, 2)
            b, tb = prior[x], ptier[x]
            c, tc = (prior[x - bpp], ptier[x - bpp]) if x >= bpp else (0, 2)
            if f == 0:
                pred, used = 0, ()
            elif f == 1:
                pred, used = a, (ta,)
            elif f == 2:
                pred, used = b, (tb,)
            elif f == 3:
                pred, used = (a + b) // 2, (ta, tb)
            else:
                pred, used = paeth(a, b, c), (ta, tb, tc)
            t = min((t,) + used)
            if t == 0 or (f == 1 and a < 0) or (f == 2 and b < 0) or (f >= 3 and min(a, b, c) < 0):
                row[x], tier[x] = -1, 0
            else:
                row[x], tier[x] = (v + pred) & 255, t
        raw[y * stride:(y + 1) * stride] = row
        rt[y * stride:(y + 1) * stride] = tier
        prior, ptier = row, tier
    return raw, rt


def to_rgb(raw, rt, info):
    """8-bit images only: per pixel RGB (or None if unknown) and tier."""
    w, h, bd, ct = info["width"], info["height"], info["bit_depth"], info["color_type"]
    if bd != 8:
        raise Unsupported("pixel view needs bit depth 8")
    ch = CHANNELS[ct]
    pal = info["plte"]
    pix, pt = [], bytearray()
    for i in range(0, w * h * ch, ch):
        vals, t = raw[i:i + ch], min(rt[i:i + ch])
        if t == 0:
            pix.append(None)
            pt.append(0)
            continue
        if ct == 2 or ct == 6:
            rgb = tuple(vals[:3])
        elif ct == 0 or ct == 4:
            rgb = (vals[0],) * 3
        else:
            k = vals[0]
            if pal is None or 3 * k + 3 > len(pal):
                pix.append(None)
                pt.append(0)
                continue
            rgb = tuple(pal[3 * k:3 * k + 3])
        pix.append(rgb)
        pt.append(t)
    return pix, pt


def write_rgb_png(path, width, height, rgb_bytes):
    rows = b"".join(b"\x00" + rgb_bytes[y * width * 3:(y + 1) * width * 3] for y in range(height))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))

    data = (SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(data)


# Atlassian Design System colour tokens (light): success, information, neutral.
MAP_COLOURS = {2: (0x22, 0xA0, 0x6B), 1: (0x1D, 0x7A, 0xFC), 0: (0x8C, 0x9B, 0xAB)}


def render(pix, pt, width, height):
    """Recovered image (unknown pixels as a grey checkerboard) and certainty map."""
    img, cmap = bytearray(), bytearray()
    for i, (p, t) in enumerate(zip(pix, pt)):
        if p is None:
            x, y = i % width, i // width
            g = 0xC8 if ((x >> 3) + (y >> 3)) & 1 else 0xE8
            img += bytes((g, g, g))
        else:
            img += bytes(p)
        cmap += bytes(MAP_COLOURS[t])
    return bytes(img), bytes(cmap)
