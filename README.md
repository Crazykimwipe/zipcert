# zipcert

[![tests](https://github.com/Crazykimwipe/zipcert/actions/workflows/ci.yml/badge.svg)](https://github.com/Crazykimwipe/zipcert/actions/workflows/ci.yml)

**Recover a damaged ZIP, Word or Excel file, and know which bytes are right.**
**Repair bit rot exactly when a strong hash can prove it.**

[日本語](README.ja.md) · **[Try it in your browser](https://zipcert.example)** (nothing is uploaded)

![One lost sector: ordinary unzip returns 144,905 wrong bytes without a warning; zipcert labels 244,554 bytes and gets none wrong](docs/img/demo-recover.jpg)

## Why

When a disk loses a sector inside a compressed file, ordinary unzip tools either stop at
the damage or keep going and hand back wrong bytes without a warning. And when a file
looks fine, the check it passed may prove less than you think:

> This 698-byte ZIP still passes `unzip -t`, `gzip -t`, bsdtar and Python's `zipfile`
> after two bits of its compressed data are flipped. 45 bytes of content have changed.

ZIP's CRC-32 is said to catch every 2-bit error, but that holds for errors in the
uncompressed content. Disks and networks damage the compressed data.

![The 698-byte ZIP after two flipped bits: zipfile.testzip() says OK, the CRC-32 matches, 45 bytes changed](docs/img/demo-crc.jpg)

## What zipcert does

**`zipcert recover`** labels every byte it gives back:

| label | meaning |
|---|---|
| **certified** | every valid completion of the lost data gives this byte; no assumption |
| **certified under assumption** | the same under a named assumption written into the certificate (typically: no compressed-block boundary inside the lost sector); withdrawn when the file shows it is false |
| **unknown** | not established; marked visibly in the rebuilt file so that it still opens |

**`zipcert hashfix`** repairs flipped bits when a cryptographic hash of the right result is known,
and accepts a repair only if the hash matches. The repair is then proven, not guessed:

| file | the hash it checks against |
|---|---|
| Git loose object | its name (SHA-1 of the content) |
| Python wheel | the SHA-256 of each member in its own `RECORD` |
| any gzip or ZIP | a SHA-256 you supply (from a release page or a lock file) |

## Measured

| | result |
|---|---|
| one lost 512-byte sector in a Word file (the demo sample) | ordinary inflate: 144,905 wrong bytes, no error. zipcert: 244,554 bytes labelled, 0 wrong |
| 1,854 lost sectors in 25 public software archives | inflate emitted 7,763,532 wrong bytes after the gap. zipcert labelled 16,047,772 bytes, 0 wrong |
| lost areas of 3 and 4 bytes, every possible fill tried (up to 4.3 billion, on a GPU) | zipcert agrees with the exhaustive answer in 50 of 50 cases |
| random bit rot in real Git objects | 1 bit: 40/40 repaired; 2 bits: 36/40; `git fsck` clean each time, 0 wrong repairs |
| random bit rot inside real wheels, checked against RECORD | 1 bit: 20/20; 2 bits: 17/20; each byte-identical to the original |
| undetected 2-bit errors over 30,871 TeX Live files | 90,068 found, 90,796 predicted by a simple formula |

When hashfix cannot find a repair within its search, it says so; it does not return a guess.

The research behind these numbers, with proofs and reproducible experiments:
[deflate-exact-recovery](https://github.com/Crazykimwipe/deflate-exact-recovery) (how often the CRC lets errors through).

## Install

```
pip install "zipcert[hashfix] @ git+https://github.com/Crazykimwipe/zipcert"
```

`recover` needs only the standard library. `hashfix` needs numpy. It uses the C++
scanner `flipscan` when it is built, and is much faster then; otherwise it falls back to
pure Python, which is fine for files of a few hundred KB:

```
g++ -O3 -std=c++17 -pthread flipscan/flipscan.cpp -lz -o flipscan/flipscan
```

## Use

```
zipcert recover damaged.docx -o out/                 # zeroed sectors are found automatically
zipcert recover disk.zip --mapfile ddrescue.map -o out/
zipcert recover file.gz --gap 0x2000:512 -o out/

zipcert hashfix git .git/objects/ab/cdef0123...  -o fixed
zipcert hashfix wheel broken-1.0-py3-none-any.whl -o fixed.whl
zipcert hashfix file release.tar.gz --sha256 <hex> -o fixed.tar.gz
```

`recover` writes the rebuilt file (`recovered.docx`, `.xlsx`, `.zip`, ...), `certificate.json`
and a colour-coded `report.html`. It handles ZIP and Office Open XML, gzip, zlib (Git
objects), PDF streams and PNG, several lost areas, and corrupted rather than unreadable data.

## The browser demo

`site/` is a static page that runs the same Python code with
[Pyodide](https://pyodide.org) in a web worker. It has four tabs: lose a sector of a
Word file and get it back, the 698-byte ZIP that fools the CRC, Git bit rot repaired by
SHA-1, and how it works. To run it locally:

```
python site/build.py
python -m http.server 8765 --directory site
```

## Tests

```
python -m unittest discover -s tests
```

## Licence

MIT. Sample files and the Pyodide runtime have their own licences, listed in [NOTICE.md](NOTICE.md).
