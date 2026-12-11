"""Shared helpers for running flipscan and reading its output."""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))


def _find_binary():
    """flipscan from $ZIPCERT_FLIPSCAN, from PATH, or built in the source tree."""
    import shutil
    name = "flipscan.exe" if os.name == "nt" else "flipscan"
    for cand in (os.environ.get("ZIPCERT_FLIPSCAN"), shutil.which(name),
                 os.path.join(HERE, "..", "..", "flipscan", name)):
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


BIN = _find_binary()

REC = struct.Struct("<QQqIIIHHBBBBI")
CLS = ["valid", "same", "error", "trunc", "trail", "length"]
ROLE = ["flags", "dyn_header", "stored_header", "stored_data", "literal", "length_code",
        "length_extra", "dist_code", "dist_extra", "eob", "final_pad", "beyond_end", "error_token"]


def deflate(data, level=6, strategy=zlib.Z_DEFAULT_STRATEGY, mem=8):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, mem, strategy)
    return c.compress(data) + c.flush()


def run(raw, size=None, threads=None, records=True, classes=False, all_resync=False, extra=()):
    """Run flipscan on a raw DEFLATE payload. Returns (summary, records, classes)."""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "raw")
        with open(src, "wb") as f:
            f.write(raw)
        cmd = [BIN, src]
        if size is not None:
            cmd += ["--size", str(size)]
        if threads:
            cmd += ["--threads", str(threads)]
        rec = os.path.join(d, "rec")
        cls = os.path.join(d, "cls")
        if records:
            cmd += ["--records", rec]
        if classes:
            cmd += ["--classes", cls]
        if all_resync:
            cmd += ["--all-resync"]
        cmd += list(extra)
        out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
        summary = json.loads(out)
        recs = []
        if records:
            with open(rec, "rb") as f:
                blob = f.read()
            recs = [REC.unpack_from(blob, i) for i in range(0, len(blob), REC.size)]
        cl = None
        if classes:
            with open(cls, "rb") as f:
                cl = f.read()
        return summary, recs, cl


def rec_dict(r):
    bit, a, dlen, crc, rlen, span, w, ntok, cls, role, flags, _, shape = r
    return dict(bit=bit, a=a, dlen=dlen, crc=crc, rlen=rlen, span=span, weight=w, ntok=ntok,
                cls=CLS[cls], role=ROLE[role], resync=bool(flags & 1), desc=bool(flags & 2), shape=shape)


def reference(buf, n):
    """zlib's verdict on a raw DEFLATE stream: (class, output)."""
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(buf)
    except zlib.error:
        return "error", None
    if not d.eof:
        return "trunc", None
    if d.unused_data:
        return "trail", out
    if len(out) != n:
        return "length", out
    return "valid", out


def flip(raw, *bits):
    b = bytearray(raw)
    for i in bits:
        b[i >> 3] ^= 1 << (i & 7)
    return bytes(b)


def env():
    import platform
    return {"python": sys.version.split()[0], "zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
            "platform": platform.platform(), "cpus": os.cpu_count()}


def np_records(blob_or_recs):
    """Records as a numpy structured array."""
    import numpy as np
    dt = np.dtype([("bit", "<u8"), ("a", "<u8"), ("dlen", "<i8"), ("crc", "<u4"), ("rlen", "<u4"),
                   ("span", "<u4"), ("weight", "<u2"), ("ntok", "<u2"), ("cls", "u1"), ("role", "u1"),
                   ("flags", "u1"), ("pad", "u1"), ("shape", "<u4")])
    assert dt.itemsize == REC.size
    return np.frombuffer(blob_or_recs, dtype=dt)


def _run_np_binary(raw, size=None, threads=None, extra=()):
    """Like run() but returns the records as a numpy array (fast for millions)."""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "raw")
        with open(src, "wb") as f:
            f.write(raw)
        rec = os.path.join(d, "rec")
        cmd = [BIN, src, "--records", rec]
        if threads is None:
            threads = os.environ.get("FLIPSCAN_THREADS")
        if size is not None:
            cmd += ["--size", str(size)]
        if threads:
            cmd += ["--threads", str(threads)]
        cmd += list(extra)
        out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
        with open(rec, "rb") as f:
            blob = f.read()
        return json.loads(out), np_records(blob)


def _run_np_python(raw, size=None, threads=None, extra=()):
    """Pure-Python stand-in for flipscan: inflate every single flip with zlib.
    Same record layout (bit, cls, crc); slower, fine for small streams."""
    import numpy as np
    adler = "--adler" in extra
    recs = []
    for bit in range(8 * len(raw)):
        d = zlib.decompressobj(-15)
        try:
            out = d.decompress(flip(raw, bit))
            ok = d.eof and not d.unused_data
        except zlib.error:
            out, ok = None, False
        if ok and (size is None or len(out) == size):
            cls, chk = 0, (zlib.adler32(out) if adler else zlib.crc32(out))
        else:
            cls, chk = 2, 0
        recs.append(REC.pack(bit, 0, 0, chk, 0, 0, 0, 0, cls, 0, 0, 0, 0))
    rec = np_records(b"".join(recs))
    return {"engine": "python", "valid": int((rec["cls"] == 0).sum())}, rec


def run_np(raw, size=None, threads=None, extra=()):
    """Records of every single flip: from flipscan if it is built, else from zlib in Python."""
    if BIN:
        return _run_np_binary(raw, size, threads, extra)
    return _run_np_python(raw, size, threads, extra)
