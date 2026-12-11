"""zipcert: recover damaged ZIP, Office, gzip and PNG files with a label on every byte,
and repair bit rot when a strong hash proves the repair.

  zipcert recover DAMAGED -o OUTDIR [--gap OFF:LEN] [--mapfile MAP] ...
  zipcert hashfix git PATH_TO_LOOSE_OBJECT [-o OUT]
  zipcert hashfix wheel FILE.whl [-o OUT]
  zipcert hashfix file FILE --sha256 HEX [-o OUT]
"""
import sys


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "hashfix":
        from . import hashfix
        sys.argv = ["zipcert hashfix"] + sys.argv[2:]
        return hashfix.main()
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    from . import cli
    return cli.main()


if __name__ == "__main__":
    sys.exit(main())
