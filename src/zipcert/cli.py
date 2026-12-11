"""Recover what a damaged ZIP/OOXML/gzip file still proves, and rebuild a usable file.

usage: python -m zipcert.cli recover DAMAGED [--mapfile MAP] [--gap OFF:LEN] -o OUTDIR
"""

import argparse
import hashlib
import html
import io
import json
import re
import zipfile
import zlib
from pathlib import Path

from . import png
from .floating import certify_floating
from .certify import certify
from .locate import certify_unknown
from .multigap import certify_multi, merge_holes, middle_fragments
from .containers import git_size, open_streams
from .syntax import Invalid, prefix as decode_prefix
from .office import rebuild_docx, rebuild_sheet
from .xmlsplice import splice

SECTOR = 512


def read_mapfile(path):
    """GNU ddrescue mapfile: every area whose status is not '+' is treated as unreadable."""
    bad = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 3 and parts[2] in "+-*/?":
            pos, size = int(parts[0], 0), int(parts[1], 0)
            if parts[2] != "+":
                bad.append((pos, pos + size))
    return bad


def zero_sectors(raw, lo, hi, clip_end=False):
    """All-zero aligned sectors meeting [lo, hi), clipped to it: the typical fill
    for unreadable sectors. A sector that straddles lo or hi counts if the whole
    sector is zero. With clip_end, a final partial sector of the file counts too."""
    found = []
    zero = bytes(SECTOR)
    for s in range((lo // SECTOR) * SECTOR, hi, SECTOR):
        chunk = raw[s:s + SECTOR]
        if chunk == zero or (clip_end and s + SECTOR > len(raw) and chunk and chunk == zero[:len(chunk)]):
            a, b = max(s, lo), min(s + SECTOR, hi)
            if found and found[-1][1] == a:
                found[-1] = (found[-1][0], b)
            else:
                found.append((a, b))
    return found


def classify(values, prefix, assumption):
    """Per-byte class: 2 = certified without assumption, 1 = certified under an assumption, 0 = unknown."""
    cls = bytearray(len(values))
    for i, v in enumerate(values):
        if v >= 0:
            cls[i] = 2 if (i < prefix or assumption is None) else 1
    return cls


def runs(cls):
    out, start = [], 0
    for i in range(1, len(cls) + 1):
        if i == len(cls) or cls[i] != cls[start]:
            out.append((start, i, cls[start]))
            start = i
    return out


def render(name, values, cls, rep, context=700):
    total = len(values)
    counts = [cls.count(k) for k in (2, 1, 0, 3)]
    parts = ['<section><h2>%s</h2>' % html.escape(name),
             '<p class="sum"><span class="c2">%s certified</span> · <span class="c1">%s certified under assumption</span>'
             ' · <span class="c3">%s verified</span> · <span class="c0">%s unknown</span> of %s bytes. Route: %s%s</p>'
             % (f"{counts[0]:,}", f"{counts[1]:,}", f"{counts[3]:,}", f"{counts[2]:,}", f"{total:,}",
                html.escape(str(rep.get("route"))),
                " — assumption: " + html.escape(rep["assumption"]) if rep.get("assumption") else "")]
    rs = runs(cls)
    show = bytearray(total)
    for a, b, k in rs:
        if k == 0:
            for i in range(max(0, a - context), min(total, b + context)):
                show[i] = 1
    parts.append("<pre>")
    i = 0
    for a, b, k in rs:
        if k == 0:
            parts.append('<span class="gap">⟨ %s bytes unknown ⟩</span>' % f"{b - a:,}")
            continue
        seg = bytes(values[a:b])
        lo, hi = a, b
        if not any(show[a:b]):
            parts.append('<span class="skip">⋯ %s bytes ⋯</span>' % f"{b - a:,}")
            continue
        # elide long middles
        if b - a > 2 * context:
            head = seg[:context] if show[a] else b""
            tail = seg[-context:] if show[b - 1] else b""
            text = (html.escape(head.decode("utf-8", "replace")) +
                    '</span><span class="skip">⋯ %s bytes ⋯</span><span class="c%d">' % (f"{b - a - len(head) - len(tail):,}", k) +
                    html.escape(tail.decode("utf-8", "replace")))
        else:
            text = html.escape(seg.decode("utf-8", "replace"))
        parts.append('<span class="c%d">%s</span>' % (k, text))
    parts.append("</pre></section>")
    return "".join(parts)


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><title>Recovery report</title>
<style>
:root{--bg:#fff;--fg:#172b4d;--c2:#dcfff1;--c1:#e9f2ff;--c0:#f1f2f4;--c3:#f3f0ff;--gapfg:#626f86;--line:#dcdfe4}
@media (prefers-color-scheme:dark){:root{--bg:#1d2125;--fg:#dee4ea;--c2:#164b35;--c1:#09326c;--c0:#2c333a;--c3:#352c63;--gapfg:#9fadbc;--line:#38414a}}
body{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:24px auto;max-width:1100px;padding:0 16px}
pre{white-space:pre-wrap;word-break:break-all;border:1px solid var(--line);border-radius:4px;padding:12px;font:12px/1.5 ui-monospace,monospace}
.c2{background:var(--c2)}.c1{background:var(--c1)}.c3{background:var(--c3);outline:1px dashed #8270db}.c0,.gap,.skip{background:var(--c0);color:var(--gapfg)}
.gap{font-weight:600;padding:0 4px}.sum span{padding:1px 6px;border-radius:3px}
</style><h1>Recovery report</h1>
<p><span class="c2">Certified</span>: every valid completion of the missing data gives this byte.
<span class="c1">Certified under assumption</span>: the same, provided the missing area holds no DEFLATE block boundary
(or, after a detected boundary, that the earliest valid resynchronisation is the true one;
or that the block at the erasure follows the zlib block size seen in the file's other blocks, which rules out a boundary there).
<span class="c3">Verified</span>: not certified; a completion taken from a reference (another release of the same file)
whose member has the recorded length and CRC-32 and recompresses bit-exactly to the intact compressed data.
<span class="c0">Unknown</span>: not established.</p>
%s</html>"""


def write_fragments(out_dir, name, rep, sections):
    """Fragments between erased areas: certified runs at unknown positions.
    Writes each as a file and a report section; leaves a summary in rep."""
    frags = rep.pop("fragments", None)
    if not frags:
        return
    safe = re.sub(r"[^\w.-]+", "_", name).strip("_")
    summary = []
    for k, f in enumerate(frags, 1):
        vals = f["values"]
        if not any(v >= 0 for v in vals):
            continue
        cls = bytearray((0 if v < 0 else 1 if f["assumption"] else 2) for v in vals)
        fname = "recovered-%s-fragment%d.bin" % (safe, k)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / fname).write_bytes(bytes(v if v >= 0 else 0 for v in vals))
        summary.append({"file": fname, "after_erasure": f["after_hole"], "length": len(vals),
                        "certified": cls.count(2), "certified_under_assumption": cls.count(1),
                        "assumption": f["assumption"]})
        sections.append(render("%s — fragment after erased area %d (position not known)" % (name, f["after_hole"]),
                               vals, cls, {"route": "fragment", "assumption": f["assumption"]}))
    rep["fragments"] = summary


EXHAUSTIVE_MAX = 3                       # bytes: 256^3 fills take about a minute on one CPU core


def try_exhaustive(left, k, right, n, crc):
    """Certificate by trying every value of a small erasure (see exhaustive.py);
    None when the erasure is outside what the exhaustive scan handles."""
    from .exhaustive import Unsupported, certify_exhaustive
    try:
        rep = certify_exhaustive(left, k, right, n, crc)
    except (Unsupported, Invalid):
        return None
    if rep["status"] != "ok":
        return None
    rep.pop("common_length", None)
    return rep


def complete_from_reference(left, gap, right, n, crc, name, folder):
    """Certificate, then verified completion from same-named members of the
    archives in `folder`. An accepted completion replaces the values and is
    reported as verified (not certified)."""
    from .complete import align_proposals, fill, skeletons, verify, verified_values
    rep, shapes = skeletons(left, gap, right, n, crc, prune=True, cut_token=True, edge=True)
    refs = []
    for f in sorted(Path(folder).iterdir()):
        try:
            with zipfile.ZipFile(f) as z:
                refs.append(z.read(name))
        except (zipfile.BadZipFile, KeyError, OSError, IsADirectoryError):
            pass
    accepted = []
    for q, p, s, values in shapes:
        for ref in refs:
            for mid in align_proposals(ref, bytes(values[:p]), values, p, s):
                m = fill(values, p, mid)
                if verify(m, left, gap, right, n, crc)["ok"]:
                    accepted.append((q, m))
    rep["reference_members"] = len(refs)
    if accepted:
        rep["verified"] = "length, CRC-32 and bit-exact recompression of a completion from a reference"
        vals = verified_values(accepted, n)
        rep["verified_values"] = [v if c < 0 else -1 for c, v in zip(rep["values"], vals)]
    return rep


def recover(path, out_dir, mapfile=None, gaps=None, trust_length=True, reference=None):
    raw = Path(path).read_bytes()
    bad = read_mapfile(mapfile) if mapfile else []
    bad += gaps or []
    if raw[:8] == png.SIG:
        return recover_png(path, raw, out_dir, bad)
    streams = open_streams(path)
    out_dir.mkdir(parents=True, exist_ok=True)
    results, sections, members = [], [], {}
    for s in streams:
        if s.status:
            results.append({"stream": s.name, "status": s.status})
            continue
        if s.layout:
            results.append({"stream": s.name, "note": s.layout + " (assumes no bytes between members)"})
        lo, hi = s.offset, s.offset + s.size
        holes = [(max(a, lo), min(b, hi)) for a, b in bad if a < hi and b > lo] or zero_sectors(raw, lo, hi)
        if s.container == "gzip":
            # The trailer (CRC-32, ISIZE) is trusted only if it is not damaged.
            zs = [] if bad else zero_sectors(raw, lo, len(raw), clip_end=True)
            if not bad:
                holes = [(max(a, lo), min(b, hi)) for a, b in zs if a < hi]
                holes = [h for h in holes if h[0] < h[1]]
            if any(a < hi + 8 and b > hi for a, b in (bad or zs)):
                s.out_size, s.check_value = None, None
                results.append({"stream": s.name, "note": "trailer damaged: length and CRC-32 not used"})
        if s.fields is not None and s.check_value is not None:
            # ZIP keeps CRC-32 and sizes twice. If the two readable copies
            # disagree one is wrong, and a wrong length moves every byte after
            # the erasure, so neither is used.
            flo, fhi = s.fields_at
            unread = any(x < fhi and y > flo for x, y in bad) or zero_sectors(raw, flo, fhi)
            if not unread and tuple(s.fields) != (s.check_value, s.size, s.out_size):
                s.out_size, s.check_value = None, None
                results.append({"stream": s.name, "note": "local header and central directory disagree "
                                "on CRC-32 or sizes: neither is used"})
        if not trust_length and s.out_size is not None:
            s.out_size = None
        payload = raw[lo:hi]
        if not holes:
            try:
                members[s.name] = zlib.decompress(payload, -15)
                if s.layout and (len(members[s.name]) != s.out_size or zlib.crc32(members[s.name]) != s.check_value):
                    del members[s.name]
                    raise zlib.error("inferred start does not give the recorded length and CRC-32")
                if s.layout:
                    results.append({"stream": s.name, "note": "compressed data intact; inferred start "
                                    "confirmed by the recorded length and CRC-32"})
            except zlib.error:
                results.append({"stream": s.name, "status": "does not decode, but no erased area was found "
                                "(give --gap or --mapfile)"})
            continue
        rel = merge_holes([(x - lo, y - lo) for x, y in holes])
        a, b = rel[0][0], rel[-1][1]
        if s.out_size is None and (s.container in ("pdf", "gzip", "zip") or not trust_length):
            # No expanded length: certify the start at absolute offsets and the
            # end at offsets counted from the end of the stream.
            fl = certify_floating(payload[:a], b - a, payload[b:])
            if len(rel) > 1:
                fl["fragments"] = middle_fragments(payload, rel, 1 << 40)[0]
            head, tail = fl.pop("values"), fl.pop("tail")
            write_fragments(out_dir, s.name, fl, sections)
            hc = classify(head, len(head), None)
            tc = bytearray((0 if v < 0 else 2 if fl.get("assumption") is None else 1) for v in tail)
            results.append({"stream": s.name, "erased": [a + lo, b + lo], "expanded_size": "unknown",
                            **fl, "start_certified": len(head), "end_certified": tc.count(2),
                            "end_certified_under_assumption": tc.count(1), "end_unknown": tc.count(0),
                            "end_bytes": len(tail)})
            sections.append(render(s.name + " — start", head, hc, fl))
            sections.append(render(s.name + " — end (positions counted from the end)", tail, tc, fl))
            safe = re.sub(r"[^\w.-]+", "_", s.name).strip("_")
            (out_dir / ("recovered-%s-start.bin" % safe)).write_bytes(bytes(head))
            (out_dir / ("recovered-%s-end.bin" % safe)).write_bytes(bytes(v if v >= 0 else 0 for v in tail))
            continue
        if s.out_size is None:                   # zlib: size from a Git header, if any
            try:
                head, _ = decode_prefix(payload[:a], 1 << 40)
            except Invalid:
                head = b""
            s.out_size = git_size(head)
            if s.out_size is None:
                results.append({"stream": s.name, "status": "expanded size unknown"})
                continue
        crc = s.check_value if s.check == "crc32" else None    # None when the trailer is damaged
        if len(rel) > 1:
            rep = certify_multi(payload, rel, s.out_size, crc, prune=True, cut_token=True, edge=True)
        elif b - a <= EXHAUSTIVE_MAX and (rep := try_exhaustive(payload[:a], b - a, payload[b:], s.out_size, crc)):
            pass
        elif reference and crc is not None:
            rep = complete_from_reference(payload[:a], b - a, payload[b:], s.out_size, crc, s.name, reference)
        else:
            rep = certify(payload[:a], b - a, payload[b:], s.out_size, crc, prune=True, cut_token=True, edge=True)
        write_fragments(out_dir, s.name, rep, sections)
        values = rep.pop("values")
        cls = classify(values, rep["prefix"], rep.get("assumption"))
        vv = rep.pop("verified_values", None)
        if vv:                                   # tier 3: verified by checks, never mixed with certified
            values = list(values)
            for i, v in enumerate(vv):
                if v >= 0 and cls[i] == 0:
                    values[i], cls[i] = v, 3
        results.append({"stream": s.name, "erased": [a + lo, b + lo], **{k: v for k, v in rep.items()},
                        "certified": cls.count(2), "certified_under_assumption": cls.count(1),
                        "verified": cls.count(3), "unknown": cls.count(0)})
        sections.append(render(s.name, values, cls, rep))
        members[s.name] = (values, cls)
        if s.container in ("zlib", "pdf") and all(v >= 0 for v in values):
            full = bytes(values)
            results[-1]["adler32_ok"] = zlib.adler32(full) == s.check_value
            results[-1]["git_sha1"] = hashlib.sha1(full).hexdigest() if git_size(full) else None
    if streams and streams[0].container == "zip":
        rebuilt = rebuild_zip(path, members, out_dir / ("recovered" + Path(path).suffix))
        for r_ in results:
            if r_["stream"] in rebuilt:
                r_["rebuild"] = rebuilt[r_["stream"]]
    (out_dir / "certificate.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (out_dir / "report.html").write_text(PAGE % "".join(sections), encoding="utf-8")
    if not (streams and streams[0].container == "zip"):
        for name, item in members.items():
            if isinstance(item, bytes):          # payload intact (e.g. only the trailer was damaged)
                safe = re.sub(r"[^\w.-]+", "_", name).strip("_")
                (out_dir / ("recovered-" + safe)).write_bytes(item)
            elif isinstance(item, tuple):
                values, _ = item
                safe = re.sub(r"[^\w.-]+", "_", name).strip("_")
                (out_dir / ("recovered-" + safe)).write_bytes(bytes(v if v >= 0 else 0 for v in values))
    return results


def recover_png(path, raw, out_dir, bad):
    """PNG: IDAT chunks form one zlib stream; IHDR gives the expanded size."""
    out_dir.mkdir(parents=True, exist_ok=True)
    info = png.layout(raw, bad)
    segs = info["idat"]
    zs = png.zstream(raw, segs)
    if not bad:
        bad = [r for o, n in segs for r in zero_sectors(raw, o, o + n)]
    holes = [(max(a - 2, 0), min(b - 2, len(zs) - 6)) for a, b in png.to_stream(bad, segs)]
    holes = [h for h in holes if h[0] < h[1]]
    payload = zs[2:len(zs) - 4]
    adler = int.from_bytes(zs[-4:], "big")
    name = Path(path).name
    window = None
    if not holes:
        # Not unreadable but possibly corrupted: an IDAT chunk whose CRC-32
        # fails holds the damage (premise P0). Its location inside the chunk
        # is not known; see locate.certify_unknown.
        failing, pos = [], 0
        for off, length in segs:
            stored = int.from_bytes(raw[off + length:off + length + 4], "big")
            if zlib.crc32(raw[off - 4:off + length]) != stored:
                failing.append((pos, pos + length, off))
            pos += length
        if not failing:
            return [{"stream": name, "status": "intact"}]
        lo, hi = max(failing[0][0] - 2, 0), min(failing[-1][1] - 2, len(payload))
        window = (lo, hi, failing[0][2] - (failing[0][0] - 2), len(failing))
    if window is not None:
        lo, hi, base, count = window
        rep = certify_unknown(payload, info["n"], None, window=(lo, hi), base=base,
                              max_run=1 if count == 1 else 0)
        rep["premise"] = ("damage inside the IDAT chunk(s) whose CRC fails" +
                          ("; one 512-byte sector" if count == 1 else ""))
        values, cls = rep.pop("values"), bytearray(rep.pop("tier"))
        rep["prefix"] = lo
        a, b = lo, hi
    else:
        a, b = min(h[0] for h in holes), max(h[1] for h in holes)
        rep = certify(payload[:a], b - a, payload[b:], info["n"], None, prune=True, cut_token=True, edge=True)
        values = rep.pop("values")
        cls = classify(values, rep["prefix"], rep.get("assumption"))
    result = {"stream": name, "container": "png", "erased_stream_bytes": [a, b],
              "check": "adler32 (not used for certification)", **rep,
              "certified": cls.count(2), "certified_under_assumption": cls.count(1), "unknown": cls.count(0)}
    if all(v >= 0 for v in values):
        result["adler32_ok"] = zlib.adler32(bytes(values)) == adler
    w, h = info["width"], info["height"]
    if not info["interlace"] and info["bit_depth"] == 8:
        raw_px, rt = png.unfilter(values, cls, w, h, 8, info["color_type"])
        pix, pt = png.to_rgb(raw_px, rt, info)
        result.update(pixels=w * h, pixels_certified=pt.count(2),
                      pixels_certified_under_assumption=pt.count(1), pixels_unknown=pt.count(0))
        img, cmap = png.render(pix, pt, w, h)
        png.write_rgb_png(out_dir / ("recovered-" + name), w, h, img)
        png.write_rgb_png(out_dir / ("certainty-" + name), w, h, cmap)
    (out_dir / "certificate.json").write_text(json.dumps([result], indent=1), encoding="utf-8")
    return [result]


def rebuild_zip(path, members, target):
    """Write a new archive; damaged XML members are rebuilt from certified bytes.
    Returns {member name: rebuild statistics} for members rebuilt structurally."""
    docx_stats = {}
    try:
        src = zipfile.ZipFile(path)
        names = [i.filename for i in src.infolist()]
    except zipfile.BadZipFile:
        src, names = None, list(members)    # central directory unreadable: DEFLATE members only
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in names:
            info = zipfile.ZipInfo(name)
            item = members.get(info.filename)
            if item is None:
                try:
                    data = src.read(name)
                except Exception:
                    continue
            elif isinstance(item, bytes):
                data = item
            else:
                values, _ = item
                segs, cur = [], bytearray()
                for v in values:
                    if v >= 0:
                        cur.append(v)
                    elif cur:
                        segs.append(bytes(cur))
                        cur = bytearray()
                    elif not segs:
                        segs.append(b"")
                if cur:
                    segs.append(bytes(cur))
                # fragments too short to hold a whole element are treated as unknown
                segs = [segs[0]] + [x for x in segs[1:-1] if len(x) >= 64] + segs[-1:] if len(segs) > 2 else segs
                if info.filename.startswith("xl/worksheets/") and info.filename.endswith(".xml"):
                    data, _ = rebuild_sheet(values)
                elif info.filename == "word/document.xml" and rebuild_docx(values)[0] is not None:
                    data, stats = rebuild_docx(values)
                    docx_stats[info.filename] = stats
                elif info.filename.endswith((".xml", ".rels")):
                    data, _ = splice(segs, None)
                else:
                    data = b"".join(segs)
            dst.writestr(info.filename, data)
    return docx_stats


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("recover")
    r.add_argument("damaged", type=Path)
    r.add_argument("--mapfile", type=Path)
    r.add_argument("--gap", action="append", default=[], help="OFFSET:LENGTH of an unreadable area")
    r.add_argument("-o", type=Path, required=True)
    r.add_argument("--no-trust-length", action="store_true",
                   help="do not use the expanded length recorded by the container: certify the "
                        "start at absolute offsets and the end at offsets counted from the end")
    r.add_argument("--reference", type=Path, help="folder of other releases (ZIP/JAR/WHL) of the same "
                   "software: erased output is proposed from same-named members and kept only if "
                   "length, CRC-32 and bit-exact recompression all match (tier 'verified')")
    r.add_argument("--strict", action="store_true",
                   help="use the no-block-boundary assumption only where a known encoder's "
                        "block-size policy is visible, so that a false assumption can be detected")
    args = ap.parse_args()
    if args.strict:
        from . import certify as certify_module
        certify_module.A1_STRICT = True
    gaps = [(int(g.split(":")[0], 0), int(g.split(":")[0], 0) + int(g.split(":")[1], 0)) for g in args.gap]
    res = recover(args.damaged, args.o, args.mapfile, gaps, trust_length=not args.no_trust_length,
                  reference=args.reference)
    for r_ in res:
        if "end_bytes" in r_:
            print("%s: expanded size unknown; first %d bytes certified, last %d bytes: %d certified, "
                  "%d under assumption, %d unknown (%s)" % (
                      r_["stream"], r_["start_certified"], r_["end_bytes"], r_["end_certified"],
                      r_["end_certified_under_assumption"], r_["end_unknown"], r_.get("route")))
        elif "certified" in r_:
            print("%s: %d certified, %d under assumption, %d unknown (%s)" % (
                r_["stream"], r_["certified"], r_["certified_under_assumption"], r_["unknown"], r_.get("route")))
        else:
            print("%s: %s" % (r_["stream"], r_.get("status") or r_.get("note")))


if __name__ == "__main__":
    main()
