"""Repair bit flips in compressed data when a strong hash of the right result is known.

CRC-32 and Adler-32 are too short to prove a repair right (see RESULTS.md).
Many files, however, come with a cryptographic hash from somewhere else:

  git        a loose object's name is the SHA-1 of its content
  --sha256   a release page, a lock file (pip, npm, cargo), a Docker digest

hashfix searches compressed-bit flips with flipscan, uses the stream's own
CRC-32 or Adler-32 only to narrow the search, and accepts a candidate only if
the strong hash matches. An accepted repair is therefore proven, whether or not
the search was exhaustive; a SHA-1 or SHA-256 collision is the only way it
could be wrong. When nothing matches the report says how far the search went.

Search radius
  1 bit   every bit of the compressed data (flipscan, exhaustive), plus the
          container's own header and trailer bits
  2 bits  pairs of flips found by a checksum join over all single flips; this
          covers pairs that do not interact through copies and needs a received
          stream that still inflates to the right length

usage:
  zipcert hashfix git PATH_TO_LOOSE_OBJECT [-o OUT]
  zipcert hashfix wheel FILE.whl [-o OUT]               (digests from RECORD)
  zipcert hashfix file FILE --sha256 HEX [-o OUT]       (gzip or ZIP)
"""
import argparse
import hashlib
import json
import struct
import sys
import time
import zipfile
import zlib
from pathlib import Path

from . import flipscan as fsio

M = 65521


def prefix(raw, step=1):
    """Output before the first error, and the byte offset at which zlib gave up
    (len(raw) when it did not)."""
    d = zlib.decompressobj(-15)
    out = bytearray()
    for i in range(0, len(raw), step):
        try:
            out += d.decompress(raw[i:i + step])
        except zlib.error:
            return bytes(out), i
        if d.eof:
            return bytes(out), i + step
    return bytes(out), len(raw)


def inflate(raw):
    """(output, complete) from a raw DEFLATE stream; output may be partial."""
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(raw)
    except zlib.error:
        return None, False
    return out, d.eof and not d.unused_data


# ---------------------------------------------------------------- core search
def search(raw, size, check, target, accept, radius=2, limit=200000):
    """Flip sets (lists of bit offsets into raw) whose output passes accept().

    size    expected output length, or None when unknown
    check   'crc32' or 'adler32': the stream checksum used to narrow candidates
    target  the recorded checksum of the right output, or None if it is unknown
            or may itself be damaged (then every valid flip is tried, up to limit)
    """
    log = {"compressed_bits": 8 * len(raw)}
    found = []
    out, ok = inflate(raw)
    if ok and (size is None or len(out) == size) and accept(out, []):
        return [([], out)], {**log, "radius_searched": 0}
    extra = ["--adler"] if check == "adler32" else []
    _, rec = fsio.run_np(raw, size=size, extra=extra)
    v = rec[rec["cls"] == 0]                     # single flips that inflate to the right length
    log["valid_single_flips"] = int(len(v))
    pool = v if target is None else v[v["crc"] == target]
    log["radius1_candidates"] = int(len(pool))
    for b in pool["bit"][:limit]:
        o, ok = inflate(fsio.flip(raw, int(b)))
        if ok and accept(o, [int(b)]):
            found.append(([int(b)], o))
    log["radius_searched"] = 1
    log["radius1_complete"] = len(pool) <= limit
    if found or radius < 2:
        return found, log
    # Radius 2: needs the received stream to inflate to the right length, so that
    # each single flip's checksum change is relative to a known base output.
    if not (out is not None and inflate(raw)[1] and (size is None or len(out) == size)):
        found, log = silent_first(raw, v, size, check, target, accept, log, found)
        if found:
            return found, log
        return error_anchored(raw, size, check, target, accept, log, found)
    import numpy as np
    if target is None:
        log["radius2"] = "skipped: no recorded checksum to join on"
        return found, log
    if check == "crc32":
        want = v["crc"] ^ np.uint32(zlib.crc32(out) ^ target)
        order = np.argsort(v["crc"], kind="stable")
        keys = v["crc"][order]
    else:
        a0 = zlib.adler32(out)
        A0, B0, At, Bt = a0 & 0xffff, a0 >> 16, target & 0xffff, target >> 16
        dA = (v["crc"].astype(np.int64) & 0xffff) - A0
        dB = (v["crc"].astype(np.int64) >> 16) - B0
        key = (dA % M) * M + (dB % M)
        want = ((At - A0 - dA) % M) * M + ((Bt - B0 - dB) % M)
        order = np.argsort(key, kind="stable")
        keys = key[order]
    lo = np.searchsorted(keys, want, side="left")
    hi = np.searchsorted(keys, want, side="right")
    tried = 0
    for i in np.nonzero(hi > lo)[0]:
        for p in range(int(lo[i]), int(hi[i])):
            j = int(order[p])
            if j <= i:
                continue
            bits = [int(v["bit"][i]), int(v["bit"][j])]
            tried += 1
            o, ok = inflate(fsio.flip(raw, *bits))
            if ok and accept(o, bits):
                found.append((bits, o))
    log["radius2_pairs_tried"] = tried
    log["radius_searched"] = 2
    log["radius2_note"] = "non-interacting pairs from the checksum join"
    return found, log


def silent_first(raw, v, size, check, target, accept, log, found, budget=45.0):
    """Radius 2 when the received stream has the wrong length or fails: if one of
    the two flips was 'silent' (it keeps the original's length), undoing the other
    one first gives a stream of the right length. So every single flip of the
    received stream that restores the right length is a candidate first flip,
    followed by an exhaustive radius-1 search."""
    t0 = time.time()
    firsts = [int(b) for b in v["bit"]]
    done = 0
    for b in firsts:
        if time.time() - t0 > budget:
            break
        sub, _ = search(fsio.flip(raw, b), size, check, target,
                        lambda o, bits, b=b: accept(o, [b] + bits), radius=1)
        done += 1
        if sub:
            found.extend(([b] + bits, o) for bits, o in sub)
            break
    log["radius2_silent_first"] = {"first_flips": len(firsts), "searched": done,
                                   "complete": done == len(firsts)}
    log["radius_searched"] = 2
    return found, log


def error_anchored(raw, size, check, target, accept, log, found, window=4096, budget=60.0):
    """Radius 2 when the received stream fails to inflate: one flipped bit lies
    before the point where zlib gives up. Try each bit in a window before that
    point; keep those that let inflation get further, and run an exhaustive
    radius-1 search on each of them. Covers interacting pairs too."""
    _, e = prefix(raw)
    lo = max(0, 8 * e - window)
    hi = min(8 * len(raw), 8 * e + 8)
    keep = []
    for b in range(lo, hi):
        _, e2 = prefix(fsio.flip(raw, b), 16)
        if e2 > e + 16 or e2 >= len(raw):
            keep.append(b)
    keep.sort(key=lambda b: abs(8 * e - b))      # the first flip is usually just before the error
    t0 = time.time()
    done = 0
    for b in keep:
        if time.time() - t0 > budget:
            break
        sub, _ = search(fsio.flip(raw, b), size, check, target,
                        lambda o, bits, b=b: accept(o, [b] + bits), radius=1)
        done += 1
        for bits, o in sub:
            found.append(([b] + bits, o))
        if found:
            break
    log["radius2"] = {"method": "error-anchored", "error_byte": e, "window_bits": hi - lo,
                      "first_flips_kept": len(keep), "first_flips_searched": done,
                      "complete_within_window": done == len(keep)}
    log["radius_searched"] = 2
    return found, log


# ---------------------------------------------------------------- Git loose objects
def git_object(path, oid=None, radius=2):
    data = Path(path).read_bytes()
    if oid is None:
        p = Path(path)
        oid = p.parent.name + p.name
    oid = oid.lower()

    def accept(o, bits):
        return hashlib.sha1(o).hexdigest() == oid

    rep = {"kind": "git loose object", "oid": oid, "file_bytes": len(data)}
    if len(data) < 7:
        return {**rep, "status": "too short"}, None
    # zlib wrapper: 2-byte header, raw DEFLATE, 4-byte Adler-32 (big-endian).
    raw, adler = data[2:-4], struct.unpack(">I", data[-4:])[0]
    head, _ = prefix(raw[:4096], 64)
    size = None
    if head:
        try:
            h, rest = head.split(b"\0", 1)
            kind, n = h.split(b" ")
            if kind in (b"blob", b"tree", b"commit", b"tag"):
                size = len(h) + 1 + int(n)
        except ValueError:
            pass
    rep["size_from_header"] = size
    found, log = search(raw, size, "adler32", adler, accept, radius)
    if not found:                                # the Adler-32 trailer itself may be hit
        found, log2 = search(raw, size, "adler32", None, accept, 1)
        log["retry_without_adler"] = log2
    rep["search"] = log
    if not found:
        return {**rep, "status": "not repaired"}, None
    bits, out = found[0]
    fixed = data[:2] + fsio.flip(raw, *bits) + struct.pack(">I", zlib.adler32(out))
    if (fixed[0] * 256 + fixed[1]) % 31 or fixed[0] & 0x0f != 8:
        fixed = b"\x78\x01" + fixed[2:]          # header bit hit: any valid zlib header will do
    rep.update({"status": "repaired" if bits or fixed != data else "intact",
                "flipped_bits": bits, "proof": "SHA-1 of the repaired content equals the object name",
                "changed_file_bytes": sum(a != b for a, b in zip(data, fixed)) + abs(len(data) - len(fixed))})
    return rep, fixed


# ---------------------------------------------------------------- gzip / ZIP with a file hash
def indexed_radius2(name, raw, size, crc, seconds=30.0):
    """The complete radius-2 engine of deflate-exact-recovery is not bundled here."""
    return [], {"status": "unavailable in this package"}


def whole_file(path, sha256, radius=2, max_combos=4096):
    """Each compressed stream is repaired on its own against its CRC-32 (and length);
    every combination of stream candidates, with and without one extra flip in the
    container's own bytes, is then checked against the SHA-256 of the whole file."""
    import itertools
    data = Path(path).read_bytes()
    sha256 = sha256.lower()
    rep = {"file": str(path), "file_bytes": len(data), "sha256": sha256}

    def good(buf):
        return hashlib.sha256(buf).hexdigest() == sha256

    if good(data):
        return {**rep, "status": "intact"}, data
    if data[:2] == b"\x1f\x8b":
        regions = gzip_regions(data)
    elif data[:4] == b"PK\x03\x04":
        regions = zip_regions(data)
    else:
        return {**rep, "status": "unsupported container"}, None
    rep["streams"] = []
    options = []                                  # per stream: candidate lists of absolute bit offsets
    for r in regions:
        lo, hi, size = r["lo"], r["hi"], r["size"]
        raw = data[lo:hi]
        out, ok = inflate(raw)
        crcs = sorted(set(r["crcs"]))
        if ok and len(out) == size and zlib.crc32(out) in crcs:
            options.append([[]])
            continue
        entry = {"name": r["name"]}
        cands = []
        if ok and len(out) == size:
            cands.append([])                      # payload may be fine and a recorded CRC hit instead
        for crc in crcs:
            acc = (lambda o, bits, crc=crc: zlib.crc32(o) == crc and len(o) == size)
            found, log = search(raw, size, "crc32", crc, acc, 1)
            if not found and radius >= 2:
                found, how = indexed_radius2(r["name"], raw, size, crc)
                log["indexed_engine"] = how
            if not found and radius >= 2:
                found, log2 = search(raw, size, "crc32", crc, acc, 2)
                log["radius2_fallback"] = log2.get("radius2")
            entry.setdefault("search", []).append(log)
            for bits, _ in found:
                cands.append([8 * lo + x for x in bits])
        entry["candidates"] = len(cands)
        rep["streams"].append(entry)
        options.append(cands or [[]])
    covered = set()
    for r in regions:
        covered.update(range(r["lo"], r["hi"]))
    meta = [8 * i + b for i in range(len(data)) if i not in covered for b in range(8)]
    combos = 0
    for combo in itertools.product(*options):
        combos += 1
        if combos > max_combos:
            break
        flips = [x for c in combo for x in c]
        base = bytearray(data)
        for x in flips:
            base[x >> 3] ^= 1 << (x & 7)
        if good(bytes(base)):
            return {**rep, "status": "repaired", "flipped_file_bits": flips,
                    "proof": "SHA-256 of the repaired file equals the given hash"}, bytes(base)
        for x in meta:                            # one more flip in headers, names, sizes, CRC fields
            base[x >> 3] ^= 1 << (x & 7)
            if good(bytes(base)):
                return {**rep, "status": "repaired", "flipped_file_bits": flips + [x],
                        "proof": "SHA-256 of the repaired file equals the given hash"}, bytes(base)
            base[x >> 3] ^= 1 << (x & 7)
    rep["combinations_checked"] = combos
    rep["metadata_bits"] = len(meta)
    return {**rep, "status": "not repaired"}, None


# ---------------------------------------------------------------- wheels: SHA-256 per member from RECORD
def wheel(path, radius=2):
    """A wheel (.whl) lists the SHA-256 of every member in *.dist-info/RECORD, so each
    damaged member can be repaired and proven on its own, with no outside hash."""
    import base64
    import io
    data = Path(path).read_bytes()
    regions = zip_regions(data)
    record = None
    for r in regions:
        if r["name"].endswith(".dist-info/RECORD"):
            out, ok = inflate(data[r["lo"]:r["hi"]])
            if ok and zlib.crc32(out) in r["crcs"]:
                record = out.decode("utf-8")
    rep = {"file": str(path), "kind": "wheel"}
    if record is None:
        return {**rep, "status": "RECORD missing or damaged"}, None
    digests = {}
    for line in record.splitlines():
        parts = line.rsplit(",", 2)
        if len(parts) == 3 and parts[1].startswith("sha256="):
            digests[parts[0]] = parts[1][7:]

    def b64(o):
        return base64.urlsafe_b64encode(hashlib.sha256(o).digest()).rstrip(b"=").decode()

    fixed = bytearray(data)
    rep["members"] = []
    for r in regions:
        lo, hi, size = r["lo"], r["hi"], r["size"]
        raw = data[lo:hi]
        want = digests.get(r["name"])
        out, ok = inflate(raw)
        if ok and len(out) == size and (b64(out) == want if want else zlib.crc32(out) in r["crcs"]):
            continue                             # intact (RECORD lists no digest for itself)
        m = {"name": r["name"]}
        if want is None:
            m["status"] = "damaged, no digest in RECORD"
            rep["members"].append(m)
            continue
        acc = (lambda o, bits, want=want: b64(o) == want)
        found, log = search(raw, size, "crc32", r["crcs"][0], acc, 1)
        if not found:                            # the recorded CRC-32 itself may be hit
            found, log = search(raw, size, "crc32", None, acc, 1)
        if not found and radius >= 2:
            found, log = search(raw, size, "crc32", r["crcs"][0], acc, 2)
        m["search"] = log
        if found:
            bits = found[0][0]
            for x in bits:
                fixed[lo + (x >> 3)] ^= 1 << (x & 7)
            m.update({"status": "repaired", "flipped_bits": bits,
                      "proof": "SHA-256 of the repaired member equals the digest in RECORD"})
        else:
            m["status"] = "not repaired"
        rep["members"].append(m)
    bad = [m for m in rep["members"] if m["status"] != "repaired"]
    rep["status"] = ("intact" if not rep["members"] else "repaired" if not bad else
                     "partly repaired" if len(bad) < len(rep["members"]) else "not repaired")
    rep["note"] = ("members are proven by RECORD; bytes outside the compressed members "
                   "(headers, names, the central directory) are not covered by RECORD")
    return rep, bytes(fixed)


def gzip_regions(b):
    flg, p = b[3], 10
    if flg & 4:
        p += 2 + struct.unpack_from("<H", b, p)[0]
    if flg & 8:
        p = b.index(b"\0", p) + 1
    if flg & 16:
        p = b.index(b"\0", p) + 1
    if flg & 2:
        p += 2
    crc, isize = struct.unpack_from("<II", b, len(b) - 8)
    return [{"name": "gzip member", "lo": p, "hi": len(b) - 8, "size": isize, "crcs": [crc]}]


def zip_regions(b):
    """Deflated members from the local headers, walked in order; the central
    directory's CRC and sizes are added when it can be read. A flip in either
    copy is then survivable."""
    cd = {}
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            for i in z.infolist():
                cd[i.header_offset] = i
    except Exception:
        pass
    out, p = [], 0
    while p + 30 <= len(b) and b[p:p + 4] == b"PK\x03\x04":
        flag, method = struct.unpack_from("<HH", b, p + 6)
        crc, csize, usize = struct.unpack_from("<III", b, p + 14)
        n, e = struct.unpack_from("<HH", b, p + 26)
        lo = p + 30 + n + e
        info = cd.get(p)
        crcs = [crc] + ([info.CRC] if info else [])
        if info is not None:
            csize, usize = info.compress_size, info.file_size
        if method == 8:
            out.append({"name": b[p + 30:p + 30 + n].decode("utf-8", "replace"), "lo": lo, "hi": lo + csize,
                        "size": usize, "crcs": crcs})
        p = lo + csize + (16 if flag & 8 else 0)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    g = sub.add_parser("git")
    g.add_argument("path")
    g.add_argument("--oid")
    g.add_argument("-o", "--out")
    w = sub.add_parser("wheel", help="a .whl, checked against its own RECORD")
    w.add_argument("path")
    w.add_argument("-o", "--out")
    f = sub.add_parser("file")
    f.add_argument("path")
    f.add_argument("--sha256", required=True)
    f.add_argument("-o", "--out")
    for p in (g, f, w):
        p.add_argument("--radius", type=int, choices=(1, 2), default=2)
    a = ap.parse_args()
    t0 = time.time()
    if a.mode == "git":
        rep, fixed = git_object(a.path, a.oid, a.radius)
    elif a.mode == "wheel":
        rep, fixed = wheel(a.path, a.radius)
    else:
        rep, fixed = whole_file(a.path, a.sha256, a.radius)
    rep["seconds"] = round(time.time() - t0, 3)
    if fixed is not None and a.out:
        Path(a.out).write_bytes(fixed)
        rep["written"] = a.out
    print(json.dumps(rep, indent=1))
    return 0 if rep["status"] in ("repaired", "intact") else 1


if __name__ == "__main__":
    sys.exit(main())
