"""Locate raw DEFLATE payloads and their integrity fields in common containers."""

import re
import struct
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Stream:
    container: str
    name: str
    offset: int          # byte offset of the raw DEFLATE payload in the file
    size: int            # compressed payload length in bytes
    out_size: int | None  # expanded length when the container records it
    check: str           # "crc32" or "adler32"
    check_value: int | None
    # A second copy of (CRC-32, compressed size, expanded size) where the
    # container keeps one (ZIP local header or data descriptor), and the byte
    # range it was read from.
    fields: tuple | None = None
    fields_at: tuple | None = None
    status: str | None = None   # set when the stream cannot be located exactly
    layout: str | None = None   # premise used to locate it, if any


def zip_local_streams(path):
    """ZIP whose central directory cannot be read: scan local file headers.
    Sizes and CRC-32 come from the local header, or from the data descriptor
    (flag bit 3) found right where the compressed data ends; a member whose
    end cannot be located that way is skipped."""
    data = Path(path).read_bytes()
    result, pos = [], 0
    while True:
        o = data.find(b"PK\x03\x04", pos)
        if o < 0 or o + 30 > len(data):
            return result
        flags, method = struct.unpack_from("<HH", data, o + 6)
        crc, csize, usize, n, e = struct.unpack_from("<IIIHH", data, o + 14)
        start = o + 30 + n + e
        name = data[o + 30:o + 30 + n].decode("utf-8", "replace")
        pos = o + 4
        if method != 8 or flags & 1 or start > len(data):
            continue
        if flags & 8:
            # sizes follow the data; the descriptor must agree with its own position
            found = None
            for m in re.finditer(rb"PK\x07\x08", data[start:]):
                at = start + m.start()
                dcrc, dc, du = struct.unpack_from("<III", data, at + 4) if at + 16 <= len(data) else (0, -1, 0)
                if dc == at - start:
                    found = (dcrc, dc, du)
                    break
            if found is None:
                continue
            crc, csize, usize = found
        if start + csize > len(data):
            continue
        result.append(Stream("zip", name, start, csize, usize, "crc32", crc))
        pos = start + csize
    return result


def zip_streams(path):
    try:
        return zip_central_streams(path)
    except (zipfile.BadZipFile, OSError, struct.error):
        return zip_local_streams(path)


def zip_start_from_next(f, info, bounds):
    """Start of a member's compressed data when its local header cannot be
    read: the data end where the next local header (or the central directory)
    begins, less a data descriptor; this assumes no bytes between members.
    Returns the offset, or a reason string."""
    nxt = next((x for x in bounds if x > info.header_offset), None)
    if nxt is None:
        return "no following header to measure from"
    end = nxt
    if info.flag_bits & 8:
        f.seek(nxt - 16)
        tail = f.read(16)
        if tail[:4] == b"PK\x07\x08":
            end -= 16
        elif tail[4:8] == info.CRC.to_bytes(4, "little"):
            end -= 12
        else:
            return "data descriptor not found"
    start = end - info.compress_size
    raw_name = info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437", "replace")
    if start < info.header_offset + 30 + len(raw_name):
        return "sizes do not fit between the headers"
    return start


def zip_central_streams(path):
    result = []
    with zipfile.ZipFile(path) as z, open(path, "rb") as f:
        bounds = sorted({i.header_offset for i in z.infolist()} | {z.start_dir})
        for info in z.infolist():
            if info.compress_type != 8 or info.flag_bits & 1:
                continue
            f.seek(info.header_offset)
            header = f.read(30)
            if header[:4] != b"PK\x03\x04":
                s = zip_start_from_next(f, info, bounds)
                if isinstance(s, str):
                    result.append(Stream("zip", info.filename, -1, 0, info.file_size, "crc32", info.CRC,
                                         status="local header unreadable; " + s + "; member not certified"))
                else:
                    result.append(Stream("zip", info.filename, s, info.compress_size, info.file_size,
                                         "crc32", info.CRC,
                                         status=None, layout="start inferred from the next header"))
                continue
            n, e = struct.unpack_from("<HH", header, 26)
            start = info.header_offset + 30 + n + e
            flags = struct.unpack_from("<H", header, 6)[0]
            if flags & 8:                        # data descriptor after the data
                f.seek(start + info.compress_size)
                dd = f.read(16)
                at = start + info.compress_size
                if dd[:4] == b"PK\x07\x08":
                    dd, at = dd[4:], at + 4
                fields = struct.unpack_from("<III", dd.ljust(12, b"\0"), 0)
                fields_at = (at, at + 12)
            else:
                fields = struct.unpack_from("<III", header, 14)
                fields_at = (info.header_offset + 14, info.header_offset + 26)
            if 0xFFFFFFFF in fields:             # ZIP64: the sizes live elsewhere
                fields = fields_at = None
            result.append(Stream("zip", info.filename, start, info.compress_size,
                                 info.file_size, "crc32", info.CRC, fields, fields_at))
    return result


def gzip_streams(path):
    """Single- or multi-member gzip. Member ends are found by inflating."""
    data = open(path, "rb").read()
    result, pos, idx = [], 0, 0
    while pos + 18 <= len(data) and data[pos:pos + 2] == b"\x1f\x8b":
        flags = data[pos + 3]
        p = pos + 10
        if flags & 4:
            xlen = struct.unpack_from("<H", data, p)[0]
            p += 2 + xlen
        if flags & 8:
            p = data.index(b"\0", p) + 1
        if flags & 16:
            p = data.index(b"\0", p) + 1
        if flags & 2:
            p += 2
        d = zlib.decompressobj(-15)
        try:
            d.decompress(data[p:])
            ok = d.eof
        except zlib.error:
            ok = False
        if ok:
            used = len(data) - p - len(d.unused_data)
        else:
            # Damaged member: its end cannot be found by inflating. Take it to
            # run to the trailer at the end of the file (if another member
            # follows, no phase parses to the end and nothing is certified).
            used = len(data) - 8 - p
            if used <= 0:
                break
        crc, isize = struct.unpack_from("<II", data, p + used)
        result.append(Stream("gzip", "member%d" % idx, p, used, isize, "crc32", crc))
        pos = p + used + 8
        idx += 1
    return result


def zlib_streams(path):
    """A file that is one zlib stream (RFC 1950), e.g. a Git loose object.

    The expanded size is not recorded by zlib; for a Git object it is taken
    later from the object header ("blob 1234\0"), which lies in the prefix."""
    data = open(path, "rb").read()
    if len(data) < 7 or data[0] & 15 != 8 or (data[0] * 256 + data[1]) % 31 or data[1] & 32:
        return []
    adler = int.from_bytes(data[-4:], "big")
    return [Stream("zlib", "stream", 2, len(data) - 6, None, "adler32", adler)]


GIT_HEADER = re.compile(rb"(blob|tree|commit|tag) ([0-9]{1,12})\x00")


def git_size(prefix):
    """Expanded size of a Git object from its decoded header, or None."""
    m = GIT_HEADER.match(bytes(prefix[:40]))
    return m.end() + int(m.group(2)) if m else None


def open_streams(path):
    path = str(path)
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic[:2] == b"\x1f\x8b":
        return gzip_streams(path)
    if magic == b"PK\x03\x04":
        return zip_streams(path)
    if magic == b"%PDF":
        return pdf_streams(path)
    found = zlib_streams(path)
    if found:
        return found
    with open(path, "rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - (1 << 16) - 22))
        if b"PK\x05\x06" in f.read():
            return zip_central_streams(path)   # a ZIP whose first sector is damaged
    raise ValueError("unsupported container: " + path)


PDF_OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\s*<<(.{0,4000}?)>>\s*stream\r?\n", re.S)
PDF_LEN = re.compile(rb"/Length\s+(\d+)(\s+(\d+)\s+R)?")


def pdf_streams(path):
    """FlateDecode streams of a PDF (single filter, zlib-wrapped).

    The expanded length is not recorded, so out_size is None; the payload is
    the raw DEFLATE data between the 2-byte zlib header and the Adler-32.
    """
    raw = Path(path).read_bytes()
    result = []
    for m in PDF_OBJ.finditer(raw):
        d = m.group(3)
        if b"/FlateDecode" not in d or re.search(rb"/Filter\s*\[[^\]]*/\w+[^\]]*/\w+", d):
            continue
        lm = PDF_LEN.search(d)
        if lm is None:
            continue
        if lm.group(2):
            ref = re.search(rb"(?<![0-9])" + lm.group(1) + rb"\s+" + lm.group(3) + rb"\s+obj\s*(\d+)\s*endobj", raw)
            if ref is None:
                continue
            length = int(ref.group(1))
        else:
            length = int(lm.group(1))
        start = m.end()
        data = raw[start:start + length]
        if len(data) < 8 or (data[0] & 0x0F) != 8 or ((data[0] << 8) | data[1]) % 31 or data[1] & 0x20:
            continue
        n, how = pdf_expanded_size(raw, d)
        result.append(Stream("pdf", "obj%s" % m.group(1).decode() + ("" if how is None else " (%s)" % how),
                             start + 2, length - 6, n, "adler32", int.from_bytes(data[-4:], "big")))
    return result


def _pdf_value(raw, d, key):
    """Integer value of /key in dictionary text d (direct or one indirect reference)."""
    m = re.search(rb"/" + key + rb"\s+(\d+)(\s+(\d+)\s+R)?(?![\d.])", d)
    if m is None:
        return None
    if not m.group(2):
        return int(m.group(1))
    ref = re.search(rb"(?<![0-9])" + m.group(1) + rb"\s+" + m.group(3) + rb"\s+obj\s*(\d+)\s*endobj", raw)
    return int(ref.group(1)) if ref else None


def _pdf_object(raw, num, gen):
    m = re.search(rb"(?<![0-9])" + num + rb"\s+" + gen + rb"\s+obj\s*(.{0,600}?)(endobj|stream)", raw, re.S)
    return m.group(1) if m else None


def _pdf_colorspace(raw, d, depth=0):
    """Colour space family name of an image dictionary, or the component count
    of an ICCBased space (int), or None."""
    m = re.search(rb"/ColorSpace\s*(/\w+|\[\s*/\w+(\s+(\d+)\s+(\d+)\s+R)?|(\d+)\s+(\d+)\s+R)", d)
    if m is None or depth > 2:
        return None
    if m.group(5):                                   # indirect: the object holds the space
        obj = _pdf_object(raw, m.group(5), m.group(6))
        return None if obj is None else _pdf_colorspace(raw, b"/ColorSpace " + obj, depth + 1)
    name = m.group(1).lstrip(b"[ \r\n\t").split()[0]
    if name == b"/ICCBased":
        if not m.group(2):
            return None
        obj = _pdf_object(raw, m.group(3), m.group(4))
        n = None if obj is None else re.search(rb"/N\s+(\d+)", obj)
        return int(n.group(1)) if n else None
    return name


def pdf_expanded_size(raw, d):
    """Expanded length a FlateDecode stream must have, from its dictionary:
    (n, source) or (None, None). Sources: /DL; font programs (/Length1..3);
    cross-reference streams (/W, /Size, /Index); images (/Width, /Height,
    /BitsPerComponent, colour space, PNG/TIFF predictor in /DecodeParms)."""
    if b"/DL" in d:
        v = _pdf_value(raw, d, b"DL")
        if v is not None:
            return v, "DL"
    l1 = _pdf_value(raw, d, b"Length1")
    if l1 is not None:
        l2, l3 = _pdf_value(raw, d, b"Length2"), _pdf_value(raw, d, b"Length3")
        if l2 is None and l3 is None:
            return l1, "font Length1"
        if l2 is not None:
            return l1 + l2 + (l3 or 0), "font Length1-3"
    if re.search(rb"/Type\s*/XRef", d):
        w = re.search(rb"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]", d)
        size = _pdf_value(raw, d, b"Size")
        if w and size is not None:
            idx = re.search(rb"/Index\s*\[([\d\s]+)\]", d)
            count = sum(map(int, idx.group(1).split()[1::2])) if idx else size
            width = sum(int(x) for x in w.groups())
            pred = _pdf_value(raw, d, b"Predictor") or 1
            if pred >= 10:
                return count * (width + 1), "xref"
            if pred == 1:
                return count * width, "xref"
        return None, None
    if re.search(rb"/Subtype\s*/Image", d):
        w, h = _pdf_value(raw, d, b"Width"), _pdf_value(raw, d, b"Height")
        if w is None or h is None:
            return None, None
        if re.search(rb"/ImageMask\s+true", d):
            comps, bpc = 1, 1
        else:
            bpc = _pdf_value(raw, d, b"BitsPerComponent")
            name = _pdf_colorspace(raw, d)
            if bpc is None or name is None:
                return None, None
            if isinstance(name, int):
                name, comps_icc = b"/ICCBased", name
            comps = {b"/DeviceGray": 1, b"/CalGray": 1, b"/Indexed": 1, b"/DeviceRGB": 3,
                     b"/CalRGB": 3, b"/Lab": 3, b"/DeviceCMYK": 4}.get(name)
            if name == b"/ICCBased":
                comps = comps_icc
            if comps is None:
                return None, None
        parms = re.search(rb"/DecodeParms\s*<<(.*?)>>", d, re.S)
        pred = colors = cols = None
        if parms:
            pd = parms.group(1)
            pred, colors, cols = (_pdf_value(raw, pd, k) for k in (b"Predictor", b"Colors", b"Columns"))
            pbpc = _pdf_value(raw, pd, b"BitsPerComponent")
            if (colors or 1) != comps or (cols or 1) != w or (pbpc or 8) != bpc:
                return None, None
        row = -(-w * comps * bpc // 8)
        if (pred or 1) >= 10:
            return h * (row + 1), "image+PNG predictor"
        if (pred or 1) in (1, 2):
            return h * row, "image"
    return None, None
