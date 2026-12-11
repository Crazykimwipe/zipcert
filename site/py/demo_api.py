"""Glue between the browser demo and zipcert. Runs inside Pyodide.

Every function takes and returns plain Python values (bytes, dict, list) so
the worker can pass them to JavaScript without extra conversion.
"""
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path

from zipcert import cli

SECTOR = 512
BUCKETS = 400
WORK = Path("/tmp/work")


def _members(data):
    """Deflated ZIP members large enough to hold a whole aligned sector, biggest first."""
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i in z.infolist():
            if i.compress_type != zipfile.ZIP_DEFLATED:
                continue
            n, e = struct.unpack_from("<HH", data, i.header_offset + 26)
            start = i.header_offset + 30 + n + e
            first = -(-start // SECTOR) * SECTOR
            if first + SECTOR <= start + i.compress_size:
                out.append({"name": i.filename, "start": start, "csize": i.compress_size,
                            "size": i.file_size, "first": first,
                            "last": (start + i.compress_size - SECTOR) // SECTOR * SECTOR})
    out.sort(key=lambda m: -m["csize"])
    return out


def _role(name):
    """What a member of an Office or ZIP file holds, as a key the page translates."""
    n = name.lower()
    if n == "word/document.xml":
        return "body"
    if n.startswith("xl/worksheets/"):
        return "sheet"
    if n == "xl/sharedstrings.xml":
        return "strings"
    if n.startswith("ppt/slides/slide"):
        return "slide"
    if n.endswith((".png", ".jpg", ".jpeg", ".gif", ".emf", ".wmf")):
        return "image"
    if n.endswith(".xml") or n.endswith(".rels"):
        return "xml"
    return "file"


def inspect(data):
    """What the page needs to offer damage: the candidate members."""
    try:
        ms = _members(bytes(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        return {"ok": False, "error": "not_zip"}
    if not ms:
        return {"ok": False, "error": "too_small"}
    for m in ms:
        m["role"] = _role(m["name"])
    return {"ok": True, "members": ms, "file_size": len(bytes(data))}


def damage(data, member, frac):
    """Zero one aligned 512-byte sector inside the member's compressed data,
    as a disk does with a sector it cannot read."""
    data = bytes(data)
    m = next(x for x in _members(data) if x["name"] == member)
    s = m["first"] + int((m["last"] - m["first"]) * frac) // SECTOR * SECTOR
    d = bytearray(data)
    d[s:s + SECTOR] = bytes(SECTOR)
    return {"damaged": bytes(d), "sector": s, "member": member, "start": m["start"],
            "payload_offset": s - m["start"], "csize": m["csize"], "size": m["size"]}


def _naive(damaged, original, member):
    """What an ordinary unzip gets: inflate the damaged member until it stops."""
    with zipfile.ZipFile(io.BytesIO(damaged)) as z:
        info = z.getinfo(member)
    n, e = struct.unpack_from("<HH", damaged, info.header_offset + 26)
    start = info.header_offset + 30 + n + e
    payload = damaged[start:start + info.compress_size]
    d = zlib.decompressobj(-15)
    out = bytearray()
    err = None
    try:
        for i in range(0, len(payload), 4096):
            out += d.decompress(payload[i:i + 4096])
        out += d.flush()
        if not d.eof:
            err = "stream ended early"
    except zlib.error as x:
        err = str(x)
    truth = None
    if original is not None:
        with zipfile.ZipFile(io.BytesIO(original)) as z:
            truth = z.read(member)
    res = {"emitted": len(out), "error": err, "size": info.file_size,
           "crc_ok": zlib.crc32(out) == info.CRC and len(out) == info.file_size}
    if truth is not None:
        good = 0
        while good < min(len(out), len(truth)) and out[good] == truth[good]:
            good += 1
        wrong = sum(1 for a, b in zip(out, truth) if a != b) + max(0, len(out) - len(truth))
        res.update({"correct_prefix": good, "wrong": wrong})
    res["out"] = bytes(out)
    return res


def recover(damaged, name, original=None, gap=None):
    """Run the certifier exactly as the command line does and collect what the page shows."""
    damaged = bytes(damaged)
    original = bytes(original) if original is not None else None
    WORK.mkdir(parents=True, exist_ok=True)
    for p in WORK.iterdir():
        if p.is_file():
            p.unlink()
    out_dir = WORK / "out"
    out_dir.mkdir(exist_ok=True)
    for p in out_dir.iterdir():
        p.unlink()
    suffix = Path(name).suffix or ".zip"
    src = WORK / ("input" + suffix)
    src.write_bytes(damaged)

    seen = {}
    real_render = cli.render

    def spy(sname, values, cls, rep, context=700):
        seen[sname] = (list(values), bytes(cls))
        return real_render(sname, values, cls, rep, context)

    cli.render = spy
    try:
        results = cli.recover(src, out_dir, gaps=[tuple(gap)] if gap else None)
    finally:
        cli.render = real_render

    truth = {}
    if original is not None:
        with zipfile.ZipFile(io.BytesIO(original)) as z:
            for sname in seen:
                try:
                    truth[sname] = z.read(sname)
                except KeyError:
                    pass

    streams = []
    for sname, (values, cls) in seen.items():
        counts = {k: cls.count(k) for k in (2, 1, 3, 0)}
        item = {"name": sname, "size": len(values), "certified": counts[2],
                "assumption": counts[1], "verified": counts[3], "unknown": counts[0],
                "values": bytes(v & 255 for v in values), "cls": bytes(cls)}
        t = truth.get(sname)
        if t is not None:
            item["truth"] = t
        if t is not None and len(t) == len(values):
            item["wrong_certified"] = sum(1 for i, v in enumerate(values) if cls[i] == 2 and v != t[i])
            item["wrong_assumption"] = sum(1 for i, v in enumerate(values) if cls[i] == 1 and v != t[i])
            item["naive"] = _naive(damaged, original, sname)
        elif original is None:
            try:
                item["naive"] = _naive(damaged, None, sname)
            except Exception:
                pass
        streams.append(item)

    rebuilt = None
    for p in out_dir.iterdir():
        if p.name.startswith("recovered") and p.suffix == suffix:
            rebuilt = {"name": Path(name).stem + "-recovered" + suffix, "data": p.read_bytes()}
    return {"streams": streams,
            "certificate": json.loads((out_dir / "certificate.json").read_text(encoding="utf-8")),
            "report": (out_dir / "report.html").read_text(encoding="utf-8"),
            "unchanged": [r["stream"] for r in results if r.get("status") == "intact"],
            "rebuilt": rebuilt,
            "notes": [r for r in results if "note" in r or ("status" in r and "erased" not in r)]}


# ---------------------------------------------------------------- "CRC lies"

def crc_example(data, flips):
    """Flip the given (byte offset, bit) pairs of a ZIP and report what the
    standard checks say and how the content changed."""
    data = bytes(data)
    d = bytearray(data)
    for off, bit in flips:
        d[off] ^= 1 << bit
    d = bytes(d)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = z.namelist()[0]
        before = z.read(name)
        info = z.getinfo(name)
    res = {"name": name, "crc_recorded": "%08x" % info.CRC, "size_recorded": info.file_size,
           "flipped": d, "before": before}
    try:
        with zipfile.ZipFile(io.BytesIO(d)) as z:
            bad = z.testzip()
            after = z.read(name)
        res.update({"testzip": "OK" if bad is None else "bad member " + bad, "after": after,
                    "crc_after": "%08x" % zlib.crc32(after), "size_after": len(after)})
        res["changed"] = sum(1 for a, b in zip(before, after) if a != b) + abs(len(before) - len(after))
        res["kind"] = "passed" if res["changed"] else "same"
    except Exception as x:                       # BadZipFile, zlib.error, CRC mismatch
        msg = str(x)
        res.update({"testzip": "error: " + msg, "after": None, "detail": msg,
                    "kind": "crc" if "CRC" in msg else "decoder"})
    return res


def random_flip(data, seed):
    """One random bit of the compressed payload: what happens to it?"""
    import random
    data = bytes(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info = z.infolist()[0]
    n, e = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + n + e
    rnd = random.Random(seed)
    bit = rnd.randrange(info.compress_size * 8)
    return crc_example(data, [(start + bit // 8, bit % 8)]) | {"payload_bit": bit}


def tally(data, n, seed):
    """Flip n random payload bits, one at a time, and count what catches each."""
    counts = {"decoder": 0, "crc": 0, "same": 0, "passed": 0}
    for k in range(n):
        counts[random_flip(data, seed * 1_000_003 + k)["kind"]] += 1
    return counts


# ---------------------------------------------------------------- worker bridge

_IO = Path("/tmp/io")


def _dec(x):
    if isinstance(x, dict):
        if "__file__" in x:
            return Path(x["__file__"]).read_bytes()
        return {k: _dec(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_dec(v) for v in x]
    return x


def _enc(x, box):
    if isinstance(x, (bytes, bytearray)):
        _IO.mkdir(parents=True, exist_ok=True)
        p = _IO / ("out%d" % len(box))
        p.write_bytes(bytes(x))
        box.append(str(p))
        return {"__file__": str(p)}
    if isinstance(x, dict):
        return {k: _enc(v, box) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_enc(v, box) for v in x]
    return x


def call(cmd, args_json):
    """Entry point for the web worker: JSON in, JSON out; bytes travel as files."""
    fn = {"inspect": inspect, "damage": damage, "recover": recover,
          "crc_example": crc_example, "random_flip": random_flip, "tally": tally,
          "git_store": git_store, "git_damage": git_damage, "git_repair": git_repair}[cmd]
    for p in _IO.glob("out*") if _IO.exists() else []:
        p.unlink()
    return json.dumps(_enc(fn(*_dec(json.loads(args_json))), []))


# ---------------------------------------------------------------- Git bit rot (simulated)

def git_store(text):
    """Store text the way Git stores a file: the content with a "blob N\\0" header,
    named by its SHA-1, compressed with zlib."""
    import hashlib
    body = text.encode("utf-8")
    content = b"blob %d\0" % len(body) + body
    stored = zlib.compress(content, 6)
    return {"oid": hashlib.sha1(content).hexdigest(), "stored": stored,
            "stored_bytes": len(stored), "content_bytes": len(content)}


def _read_object(raw):
    """What `git cat-file` would get: the text, or the error."""
    import hashlib
    try:
        got = zlib.decompress(raw)
    except zlib.error as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "sha1": hashlib.sha1(got).hexdigest(),
            "text": got.split(b"\0", 1)[-1].decode("utf-8", "replace")}


def git_damage(stored, nbits, seed):
    """Flip nbits random bits inside the compressed data (not the 2-byte zlib
    header or the 4-byte checksum at the end)."""
    import random
    stored = bytes(stored)
    rnd = random.Random(seed)
    bits = sorted(rnd.sample(range(16, 8 * (len(stored) - 4)), nbits))
    bad = bytearray(stored)
    for b in bits:
        bad[b >> 3] ^= 1 << (b & 7)
    return {"bad": bytes(bad), "bits": bits, "read": _read_object(bytes(bad))}


def git_repair(bad, oid, original=None):
    """Try flipping every single bit; keep a candidate only if it inflates and
    the SHA-1 of the content equals the object's name."""
    import hashlib
    import time
    bad = bytes(bad)
    t0 = time.time()
    tried = inflated = 0
    fixed = None
    for b in range(8 * len(bad)):
        cand = bytearray(bad)
        cand[b >> 3] ^= 1 << (b & 7)
        tried += 1
        try:
            out = zlib.decompress(bytes(cand))
        except zlib.error:
            continue
        inflated += 1
        if fixed is None and hashlib.sha1(out).hexdigest() == oid:
            fixed = {"bit": b, "identical": original is not None and bytes(cand) == bytes(original),
                     "text": out.split(b"\0", 1)[-1].decode("utf-8", "replace")}
    return {"tried": tried, "inflated": inflated, "fixed": fixed, "seconds": round(time.time() - t0, 3)}
