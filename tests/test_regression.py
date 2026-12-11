"""Fast regression checks: no certified byte may differ from the original.

Run: python -m unittest discover -s tests   (from the deflate-evidence folder)
"""

import random
import sys
import unittest
import zlib
from bisect import bisect_right
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zipcert.certify import certify  # noqa: E402
from zipcert.containers import git_size  # noqa: E402
from zipcert.feasibility import PhaseFilter  # noqa: E402
from zipcert.certify import Chain  # noqa: E402
from zipcert.syntax import prefix  # noqa: E402
from zipcert.trace import inflate_trace  # noqa: E402
from zipcert.floating import certify_floating  # noqa: E402
from zipcert.multigap import certify_multi  # noqa: E402
from zipcert.locate import certify_unknown  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
STRATEGIES = (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED, zlib.Z_FIXED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE)


def corpus():
    """Deterministic text with repetition (the project's own notes, cycled)."""
    text = (ROOT / "src" / "zipcert" / "cli.py").read_bytes() + (ROOT / "src" / "zipcert" / "certify.py").read_bytes()
    rng = random.Random(7)
    words = text.split()
    return b" ".join(rng.choice(words) for _ in range(30000))[:150000]


def raw(data, level, strategy, mem=8):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, mem, strategy)
    return c.compress(data) + c.flush()


def wrong(values, original):
    return sum(1 for v, o in zip(values, original) if v >= 0 and v != o)


class Soundness(unittest.TestCase):
    def test_cli_gzip(self):
        """The command-line tool on damaged gzip files: a zero-filled sector in
        the payload, and one that also wipes the trailer (length and CRC-32
        must then not be used)."""
        import gzip, json, tempfile
        from zipcert.cli import recover
        data = corpus()[:80000]
        g = gzip.compress(data, 9, mtime=0)
        mid = (len(g) // 1024) * 512
        end = (len(g) // 512 - 1) * 512      # the last whole sector and the rest of the file
        for tag, damaged in (("middle", g[:mid] + bytes(512) + g[mid + 512:]),
                             ("trailer", g[:end] + bytes(len(g) - end))):
            with tempfile.TemporaryDirectory() as d:
                src = Path(d) / "x.gz"
                src.write_bytes(damaged)
                res = recover(src, Path(d) / "out")
                with self.subTest(tag=tag):
                    self.assertTrue(any("certified" in r or "start_certified" in r for r in res))
                    rec = [p for p in (Path(d) / "out").iterdir() if p.name.startswith("recovered")]
                    cert = json.loads((Path(d) / "out" / "certificate.json").read_text())
                    self.assertTrue(rec and cert)

    def test_cli_zip_fields(self):
        """A ZIP whose local header silently records a wrong expanded length:
        the copies disagree, so neither length nor CRC-32 may be used, and no
        certified byte may be wrong (a wrong length would move every byte
        after the erasure)."""
        import io, struct, tempfile, zipfile
        from zipcert.cli import recover
        data = corpus()[:120000]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.txt", data)
        damaged = bytearray(buf.getvalue())
        struct.pack_into("<I", damaged, 22, struct.unpack_from("<I", damaged, 22)[0] + 1)
        g = (len(damaged) // 2) // 512 * 512
        damaged[g:g + 512] = bytes(512)
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "x.zip"
            src.write_bytes(bytes(damaged))
            res = recover(src, Path(d) / "out")
            self.assertTrue(any("disagree" in r.get("note", "") for r in res))
            head = (Path(d) / "out" / "recovered-a.txt-start.bin").read_bytes()
            tail = (Path(d) / "out" / "recovered-a.txt-end.bin").read_bytes()
            self.assertTrue(head)
            self.assertEqual(head, data[:len(head)])
            # the text has no zero bytes, so zeros in the end file are unknown bytes
            self.assertFalse([i for i, (x, y) in enumerate(zip(tail, data[-len(tail):])) if x and x != y])

    def test_block_policy(self):
        """zlib block policy: where the visible blocks all have 2^m - 1 symbols and
        the open block cannot reach that many inside the erasure, the certificate
        names the policy instead of A1; no certified byte is wrong either way.
        Streams with irregular blocks (here Z_BLOCK flushes) never get the policy."""
        import zipcert.certify as C
        data = (corpus() * 4)[:400000]
        n, crc = len(data), zlib.crc32(data)
        named = 0
        for mem in (8, 9):
            pay = raw(data, 6, zlib.Z_DEFAULT_STRATEGY, mem)
            for g in range(len(pay) // 5, len(pay) - 2000, len(pay) // 5):
                rep = certify(pay[:g], 512, pay[g + 512:], n, crc, prune=True, cut_token=True, edge=True)
                self.assertEqual(wrong(rep["values"], data), 0)
                if (rep.get("assumption") or "").startswith("zlib-block-policy"):
                    named += 1
        self.assertGreater(named, 0)
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        pay = b"".join(c.compress(data[i:i + 7000]) + c.flush(zlib.Z_BLOCK) for i in range(0, n, 7000)) + c.flush()
        g = len(pay) // 2
        rep = certify(pay[:g], 512, pay[g + 512:], n, crc, prune=True, cut_token=True, edge=True)
        self.assertNotIn("zlib-block-policy", rep.get("assumption") or "")
        self.assertIsNone(C.policy_size([16383, 7000]))

    def test_block_policy_any(self):
        """With no complete block visible, 'zlib at some memLevel, no flush' names
        the policy only where no memLevel lets the open block end in the erasure:
        never on an erasure that contains the first block boundary (every memLevel
        and strategy), and it does name it early in a long first block."""
        import zipcert.certify as C
        from zipcert.feasibility import open_block_symbols, locate
        data = corpus()[:60000]
        n, crc = len(data), zlib.crc32(data)
        checked = 0
        for mem in range(1, 10):
            for st in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE):
                pay = raw(data, 6, st, mem)
                starts = [b.start_bit for b in inflate_trace(pay)[1]]
                if len(starts) < 2:
                    continue
                for back in (1, 2, 3, 100, 300, 500):
                    g = starts[1] // 8 - back
                    if g < 64:
                        continue
                    left = pay[:g]
                    in_left, sizes = open_block_symbols(left, True)
                    loc = locate(left, n)
                    if in_left is None or loc is None or sizes:
                        continue
                    rep = {}
                    C.block_count(left, 512, n, loc[1], dict(in_left=in_left, sizes=sizes), rep)
                    self.assertIsNone(rep.get("assumption"), (mem, st, back))
                    checked += 1
        self.assertGreater(checked, 20)
        pay = raw(data, 6, zlib.Z_DEFAULT_STRATEGY, 7)     # first block 8191 symbols, ends at byte 12972
        rep = certify(pay[:6500], 512, pay[7012:], n, crc, prune=True, cut_token=True, edge=True)
        self.assertEqual(wrong(rep["values"], data), 0)
        self.assertEqual(rep.get("assumption"), "zlib-block-policy-any")

    def test_exhaustive(self):
        """The exhaustive engine against plain zlib on every 2-byte fill:
        same number of valid fills (length; length and CRC) and the same
        common bytes. Its certificate never contains a wrong byte."""
        from zipcert.exhaustive import Engine, Unsupported, certify_exhaustive
        data = corpus()[:12000]
        n, crc = len(data), zlib.crc32(data)
        rng = random.Random(4)
        checked = 0
        for level, strategy in ((6, zlib.Z_DEFAULT_STRATEGY), (1, zlib.Z_DEFAULT_STRATEGY), (6, zlib.Z_RLE)):
            pay = raw(data, level, strategy)
            for _ in range(2):
                g = rng.randrange(40, len(pay) - 40)
                left, right = pay[:g], pay[g + 2:]
                try:
                    res = Engine(left, 2, right, n, crc).run()
                except Unsupported:
                    continue
                d0 = zlib.decompressobj(-15)
                head = d0.decompress(left)
                outs = []
                for x in range(65536):
                    d = d0.copy()
                    try:
                        o = d.decompress(x.to_bytes(2, "little") + right, n - len(head) + 1)
                    except zlib.error:
                        continue
                    if d.eof and not d.unused_data and len(o) == n - len(head):
                        outs.append(o)
                for label, os_ in (("length", outs), ("crc", [o for o in outs if zlib.crc32(head + o) == crc])):
                    want = [o0 if all(o[i] == o0 for o in os_) else -1 for i, o0 in enumerate(os_[0])]
                    self.assertEqual([int(v) for v in res[label]], want)
                self.assertEqual(res["counts"]["valid_length"] + res["fallback_valid_length"], len(outs))
                rep = certify_exhaustive(left, 2, right, n, crc)
                self.assertEqual(wrong(rep["values"], data), 0)
                checked += 1
        self.assertGreater(checked, 2)

    def test_cut_token_values(self):
        """Per-position meet of the cut token's decodings: every determined
        byte is the original on random cuts, and on the k=4 case where the
        leading-run meet kept 1 byte (kennedy.xls, level 6, filtered,
        erasure of 4 bytes at 4327) the two later agreeing bytes are certified, with no wrong byte."""
        from zipcert.feasibility import cut_token_values
        src = Path(__file__).resolve().parent / "data" / "kennedy-40k.xls"
        if not src.exists():
            self.skipTest("tests/data/kennedy-40k.xls missing")
        data = src.read_bytes()[:40000]
        rng = random.Random(1)
        determined = 0
        for level, strategy in ((6, zlib.Z_DEFAULT_STRATEGY), (6, zlib.Z_FILTERED)):
            pay = raw(data, level, strategy)
            for _ in range(150):
                g = rng.randrange(40, len(pay) - 40)
                vals, p = cut_token_values(pay[:g], len(data))
                for i, v in enumerate(vals):
                    if v >= 0:
                        self.assertEqual(v, data[p + i])
                        determined += 1
        self.assertGreater(determined, 0)
        co = zlib.compressobj(6, zlib.DEFLATED, -15, 8, 1)
        pay = co.compress(data) + co.flush()
        rep = certify(pay[:4327], 4, pay[4331:], len(data), zlib.crc32(data), prune=True, cut_token=True, edge=True)
        self.assertEqual(wrong(rep["values"], data), 0)
        self.assertEqual([rep["values"][15560], rep["values"][15566]], [data[15560], data[15566]])

    def test_cli_reference(self):
        """--reference: a completion from another release is kept only as the
        separate 'verified' tier, never as certified; a reference that differs
        inside the erased output gives no verified byte and no wrong byte."""
        import io, tempfile, zipfile
        from zipcert.cli import recover
        data = corpus()[:60000]

        def zipped(member):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("a.txt", member)
            return buf.getvalue()

        damaged = bytearray(zipped(data))
        g = (len(damaged) // 2) // 512 * 512
        damaged[g:g + 512] = bytes(512)
        near = data[:2000] + b"CHANGED" + data[2007:]                  # differs far before the erasure
        far = data[:15000] + bytes(b ^ 1 for b in data[15000:45000]) + data[45000:]   # covers the erased output
        for ref, expect in ((near, True), (far, False)):
            with tempfile.TemporaryDirectory() as d:
                d = Path(d)
                (d / "x.zip").write_bytes(bytes(damaged))
                (d / "refs").mkdir()
                (d / "refs" / "other.zip").write_bytes(zipped(ref))
                res = recover(d / "x.zip", d / "out", reference=d / "refs")
                r = next(x for x in res if x["stream"] == "a.txt")
                cert = r["certified"] + r["certified_under_assumption"]
                self.assertLess(cert, len(data))                       # the fill is not counted as certified
                self.assertEqual(r["verified"] > 0, expect)
                self.assertTrue(15000 < r["prefix"] < 43000)            # the erased output lies in the changed part
                if expect:
                    self.assertEqual(zipfile.ZipFile(d / "out" / "recovered.zip").read("a.txt"), data)

    def test_cli_zip_header(self):
        """A ZIP member whose local header is unreadable: its data are located
        from the next header and confirmed by length and CRC-32; a file whose
        first sector is unreadable is still recognised as a ZIP."""
        import io, tempfile, zipfile
        from zipcert.cli import recover
        data = corpus()[:60000]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, x in (("a.txt", data), ("b.txt", data[::-1]), ("c.txt", data[:5000])):
                z.writestr(name, x)
        intact = buf.getvalue()
        h = zipfile.ZipFile(io.BytesIO(intact)).getinfo("b.txt").header_offset
        for tag, lo, hi in (("header", h, h + 35), ("first-sector", 0, 512)):
            damaged = bytearray(intact)
            damaged[lo:hi] = bytes(hi - lo)
            with tempfile.TemporaryDirectory() as d, self.subTest(tag=tag):
                src = Path(d) / "x.zip"
                src.write_bytes(bytes(damaged))
                res = recover(src, Path(d) / "out", gaps=[(lo, hi)])
                with zipfile.ZipFile(Path(d) / "out" / "recovered.zip") as z:
                    names = z.namelist()
                    if tag == "header":
                        self.assertEqual(z.read("b.txt"), data[::-1])
                        self.assertTrue(any("confirmed" in r.get("note", "") for r in res))
                    else:
                        self.assertIn("b.txt", names)
                        self.assertTrue(any(r["stream"] == "a.txt" for r in res))

    def test_verified_completion(self):
        """The checks of a proposed fill: the true erased output is accepted at
        its shape, a fill one byte off is rejected by both CRC-32 and
        recompression, and a CRC repair of a few suspect bytes is accepted
        only when it gives the true member."""
        from zipcert.complete import crc_repair, fill, skeletons, verify
        data = corpus()[:60000]
        crc = zlib.crc32(data)
        payload = raw(data, 6, zlib.Z_DEFAULT_STRATEGY)
        g = len(payload) // 2 // 512 * 512
        left, right = payload[:g], payload[g + 512:]
        rep, shapes = skeletons(left, 512, right, len(data), crc, prune=True, cut_token=True, edge=True)
        rng = random.Random(20261221)
        hits = 0
        for q, p, s, values in shapes:
            member = fill(values, p, data[p:s])
            ok = verify(member, left, 512, right, len(data), crc, params=(6, 8, 0))["ok"]
            self.assertEqual(ok, member == data)
            hits += ok
            if member != data:
                continue
            mid = bytearray(data[p:s])
            pos = rng.sample(range(len(mid)), 3)
            for j in pos:
                mid[j] ^= 0x41
            v = verify(fill(values, p, bytes(mid)), left, 512, right, len(data), crc, params=(6, 8, 0))
            self.assertFalse(v["crc"] or v["recompress"])
            for sus in (sorted(pos), sorted(pos[:2] + [rng.randrange(len(mid))])):
                fixed = crc_repair(values, p, bytes(mid), sus, crc)
                if fixed is not None:
                    m2 = fill(values, p, fixed)
                    if verify(m2, left, 512, right, len(data), crc, params=(6, 8, 0))["ok"]:
                        self.assertEqual(m2, data)
        self.assertGreater(hits, 0)

    def test_unknown_location(self):
        """A sector overwritten with random bytes, its location known only to
        an 8 KB window (as from a failing PNG chunk CRC)."""
        data = corpus()[:60000]
        crc = zlib.crc32(data)
        rng = random.Random(20261218)
        for level, strategy in ((9, zlib.Z_DEFAULT_STRATEGY), (6, zlib.Z_HUFFMAN_ONLY)):
            payload = raw(data, level, strategy)
            t = rng.randrange(2, len(payload) // 512 - 2)
            bad = payload[:t * 512] + bytes(rng.randrange(256) for _ in range(512)) + payload[t * 512 + 512:]
            window = ((t * 512 // 8192) * 8192, min(len(bad), (t * 512 // 8192 + 1) * 8192))
            rep = certify_unknown(bad, len(data), crc, window=window)
            with self.subTest(level=level, strategy=strategy, t=t):
                self.assertEqual(wrong(rep["values"], data), 0)

    def test_floating_and_multi(self):
        """No expanded length (floating) and several holes (chain route and
        fragments, each fragment checked at its true position)."""
        data = corpus()
        crc = zlib.crc32(data)
        rng = random.Random(20261215)
        for level in (1, 9):
            for strategy in STRATEGIES:
                payload = raw(data, level, strategy)
                orig, _, toks = inflate_trace(payload, tokens=True)
                start_out = {t[0]: t[2] for t in toks}
                n = len(orig)
                g = rng.randrange(16, len(payload) - 600)
                fl = certify_floating(payload[:g], 512, payload[g + 512:])
                tail = fl["tail"]
                with self.subTest(kind="floating", level=level, strategy=strategy, g=g):
                    self.assertEqual(wrong(fl["values"], data), 0)
                    self.assertEqual(wrong(tail, data[n - len(tail):]), 0)
                for spacing in (2, 7):
                    first = rng.randrange(1, len(payload) // 512 - 2 * spacing - 1)
                    holes = [(first * 512, first * 512 + 512), ((first + spacing) * 512, (first + spacing) * 512 + 512)]
                    rep = certify_multi(payload, holes, n, crc, prune=True, cut_token=True, edge=True)
                    with self.subTest(kind="multi", level=level, strategy=strategy, first=first, spacing=spacing):
                        self.assertEqual(wrong(rep["values"], data), 0)
                        for f in rep["fragments"]:
                            if f["sync"] is None or f["sync"][0][0] == "raw":
                                continue
                            o = start_out.get(holes[f["after_hole"] - 1][1] * 8 + f["sync"][1])
                            vals = f["values"]
                            if o is None:
                                self.assertFalse(any(v >= 0 for v in vals) and f["assumption"] is None)
                                continue
                            base = o - f["sync_index"]
                            self.assertEqual(wrong(vals, data[base:base + len(vals)]), 0)

    def test_random_erasures(self):
        data = corpus()
        crc = zlib.crc32(data)
        rng = random.Random(20261210)
        cases = 0
        for level in (1, 9):
            for strategy in STRATEGIES:
                payload = raw(data, level, strategy)
                for gap in (64, 512):
                    for _ in range(2):
                        g = rng.randrange(16, len(payload) - gap)
                        left, right = payload[:g], payload[g + gap:]
                        for kw in ({}, {"prune": True, "cut_token": True, "edge": True}):
                            rep = certify(left, gap, right, len(data), crc, **kw)
                            with self.subTest(level=level, strategy=strategy, gap=gap, g=g, **kw):
                                self.assertEqual(wrong(rep["values"], data), 0)
                        cases += 1
        self.assertGreater(cases, 30)

    def test_true_phase_never_pruned(self):
        data = corpus()
        rng = random.Random(3)
        for strategy in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FIXED):
            payload = raw(data, 6, strategy)
            _, blocks, toks = inflate_trace(payload, tokens=True)
            starts = [t[0] for t in toks]
            for _ in range(4):
                g = rng.randrange(64, len(payload) - 600)
                hi = (g + 512) * 8
                if any(g * 8 <= b.start_bit < hi for b in blocks):
                    continue
                j = bisect_right(starts, hi - 1)
                if j >= len(toks) or toks[j][0] - hi >= 48:
                    continue
                q, s = toks[j][0] - hi, toks[j][2]
                left, right = payload[:g], payload[g + 512:]
                _, state = prefix(left, len(data))
                if state[0] != "huffman":
                    continue
                chain = Chain(right)
                chain.trees["open"] = state[3]
                pf = PhaseFilter(left, 512, right, len(data), chain)
                self.assertTrue(pf.feasible(q, s), (strategy, g, q, s))

    def test_git_header_size(self):
        body = b"hello world\n" * 100
        head = b"blob %d\x00" % len(body)
        self.assertEqual(git_size(head + body[:10]), len(head) + len(body))
        self.assertIsNone(git_size(b"not a git object"))


if __name__ == "__main__":
    unittest.main()
