"""hashfix: repairs are accepted only when the strong hash matches.

Run: python -m unittest discover -s tests
"""
import base64
import gzip
import hashlib
import io
import random
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zipcert import flipscan, hashfix  # noqa: E402

TEXT = (Path(__file__).resolve().parents[1] / "src" / "zipcert" / "certify.py").read_bytes()[:6000]


def flip(buf, *bits):
    b = bytearray(buf)
    for x in bits:
        b[x >> 3] ^= 1 << (x & 7)
    return bytes(b)


class Engines:
    use_binary = True

    def setUp(self):
        self.saved = flipscan.BIN
        if not self.use_binary:
            flipscan.BIN = None
        elif flipscan.BIN is None:
            self.skipTest("flipscan is not built")

    def tearDown(self):
        flipscan.BIN = self.saved

    def test_git_object(self):
        content = b"blob %d\0" % len(TEXT[:1500]) + TEXT[:1500]
        oid = hashlib.sha1(content).hexdigest()
        good = zlib.compress(content)
        rnd = random.Random(1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / oid[2:]
            for _ in range(5):
                bit = rnd.randrange(16, 8 * (len(good) - 4))
                p.write_bytes(flip(good, bit))
                rep, fixed = hashfix.git_object(p, oid, radius=1)
                self.assertEqual(rep["status"], "repaired")
                self.assertEqual(zlib.decompress(fixed), content)

    def test_wheel_member(self):
        files = {"pkg/a.py": TEXT[:3000], "pkg/b.py": TEXT[3000:]}
        rec = "".join("%s,sha256=%s,%d\n" % (n, base64.urlsafe_b64encode(hashlib.sha256(c).digest())
                                              .rstrip(b"=").decode(), len(c)) for n, c in files.items())
        rec += "pkg-1.0.dist-info/RECORD,,\n"
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            for n, c in files.items():
                z.writestr(n, c)
            z.writestr("pkg-1.0.dist-info/RECORD", rec)
        good = b.getvalue()
        r = next(x for x in hashfix.zip_regions(good) if x["name"] == "pkg/a.py")
        bit = 8 * r["lo"] + 100
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.whl"
            p.write_bytes(flip(good, bit))
            rep, fixed = hashfix.wheel(p, radius=1)
        self.assertEqual(rep["status"], "repaired")
        self.assertEqual(fixed, good)

    def test_gzip_with_sha256(self):
        good = gzip.compress(TEXT, mtime=0)
        sha = hashlib.sha256(good).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.gz"
            p.write_bytes(flip(good, 8 * 40 + 3))
            rep, fixed = hashfix.whole_file(p, sha, radius=1)
        self.assertEqual(rep["status"], "repaired")
        self.assertEqual(fixed, good)

    def test_wrong_hash_is_never_accepted(self):
        good = gzip.compress(TEXT, mtime=0)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.gz"
            p.write_bytes(flip(good, 8 * 40 + 3))
            rep, fixed = hashfix.whole_file(p, "0" * 64, radius=1)
        self.assertEqual(rep["status"], "not repaired")
        self.assertIsNone(fixed)


class WithFlipscan(Engines, unittest.TestCase):
    use_binary = True


class PurePython(Engines, unittest.TestCase):
    use_binary = False


if __name__ == "__main__":
    unittest.main()
